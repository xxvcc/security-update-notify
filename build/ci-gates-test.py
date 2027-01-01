#!/usr/bin/env python3
"""Run the workflow's local decisions and archive allowlists against isolated fixtures."""
from __future__ import annotations

import gzip
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "build/release-archive-test.py"


def workflow(filename):
    # Keep Actions' "on" and other scalars as strings, including explicit
    # false. BaseLoader constructs only lists, dictionaries and strings.
    source = ROOT / ".github/workflows" / filename
    return yaml.load(source.read_text(), Loader=yaml.BaseLoader)


CI = workflow("ci.yml")
MIRROR = workflow("mirror-release.yml")


def step(job, step_id):
    entry, = (item for item in job["steps"] if item.get("id") == step_id)
    return entry["run"]


def commands(job):
    return "\n".join(item.get("run", "") for item in job["steps"])


class GateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def bash(self, script, **variables):
        return subprocess.run(
            ["bash", "-c", script], cwd=self.work, text=True, capture_output=True,
            env={"PATH": "/usr/bin:/bin", **variables}, timeout=15,
        )

    def test_canary_checks_dependencies_without_blocking_updates(self):
        canary = (ROOT / "build/live-canary.sh").read_text()
        checks = canary[canary.index("capture_bounded_rc()"):canary.index("curl_args=(")]
        for name, body in {
            "apt-get": '[[ "$*" == "-s check -qq" && ! -e broken ]] || exit 100',
            "dpkg": '[[ "$*" == "--audit" ]] || exit 1\nif [[ -e unfinished ]]; then echo "unfinished package"; fi',
        }.items():
            stub = self.work / name
            stub.write_text("#!/bin/bash\n" + body + "\n")
            stub.chmod(0o700)
        script = r"""
set -euo pipefail
work=$PWD
export PATH="$work:$PATH"
die() { echo "$*" >&2; exit 1; }
""" + checks + r"""
[[ "$apt_check_before_rc" == 0 && "$dpkg_audit_before_clean" == 1 ]]
touch "$STATE"
assert_package_state_not_regressed after-install
"""
        for state, error in [("healthy", ""), ("broken", "clean apt-get check baseline"),
                             ("unfinished", "clean dpkg audit baseline")]:
            with self.subTest(state=state):
                p = self.bash(script, STATE=state)
                (self.work / state).unlink(missing_ok=True)
                self.assertEqual(p.returncode, int(bool(error)), p.stderr)
                if error:
                    self.assertIn(error, p.stderr)

    def test_changes(self):
        script = r"""
git() {
    case "$1" in
        cat-file) return 0 ;;
        diff) cat changes; return "$DIFF_STATUS" ;;
        *) return 2 ;;
    esac
}
""" + step(CI["jobs"]["changes"], "classify")
        for blob, status, tier in [
            (b"docs/with\nnewline.md\0README.md\0", 0, "false"),
            (b"README.md\0build/with\nnewline.sh\0", 0, "true"),
            (b"", 0, "true"),
            (b"", 128, "true"),
            (b"docs/partial.md\0", 128, "true"),
        ]:
            with self.subTest(blob=blob, status=status):
                (self.work / "changes").write_bytes(blob)
                out = self.work / "out"
                out.write_text("")
                p = self.bash(script, BASE_SHA="a"*40, HEAD_SHA="b"*40, EVENT_NAME="push",
                              DIFF_STATUS=str(status), GITHUB_OUTPUT=str(out))
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(out.read_text(), f"full_ci={tier}\n")

    def test_gate_requires_explicit_tier(self):
        jobs = ("quality", "bootstrap", "package", "rpm-lifecycle", "best-effort-apt-lifecycle",
                "best-effort-rpm-lifecycle", "lifecycle", "multiarch")
        for tier in (None, "", "FALSE", "false", "true"):
            outputs = {} if tier is None else {"full_ci": tier}
            needs = {"changes": {"result": "success", "outputs": outputs}, "docs": {"result": "success"}}
            needs.update({k: {"result": "success" if tier == "true" else "skipped"} for k in jobs})
            p = self.bash(step(CI["jobs"]["ci-gate"], "check_tier"), NEEDS_JSON=json.dumps(needs))
            self.assertEqual(p.returncode == 0, tier in ("true", "false"), (tier, p.stderr))

        self.assertEqual(set(CI["jobs"]["ci-gate"]["needs"]), {"changes", "docs", *jobs})
        for failed in ("docs", *jobs):
            needs[failed]["result"] = "failure"
            p = self.bash(step(CI["jobs"]["ci-gate"], "check_tier"), NEEDS_JSON=json.dumps(needs))
            self.assertNotEqual(p.returncode, 0)
            needs[failed]["result"] = "success"

    def test_shell_syntax_at_each_position(self):
        (self.work / "build").mkdir()
        scripts = ["sun.sh", "build/a.sh", "build/b.sh"]
        for bad in [*scripts, None]:
            for name in scripts:
                (self.work / name).write_text("if then\n" if name == bad else "true\n")
            p = self.bash(step(CI["jobs"]["bootstrap"], "shell_syntax"))
            self.assertEqual(p.returncode == 0, bad is None, (bad, p.stderr))

    def test_qemu_runners_support_static_emulator_paths(self):
        for job in (CI["jobs"]["multiarch"], MIRROR["jobs"]["verify-release"]):
            self.assertEqual(job["runs-on"], "ubuntu-24.04")
            self.assertIn("qemu-user-static", commands(job))

    def test_multiarch_uses_isolated_state(self):
        # Run the packaged-architecture gate intact with five fixture runtimes.
        self.assertIn("bash build/multiarch-test.sh package", commands(CI["jobs"]["multiarch"]))
        self.assertIn("bash build/multiarch-test.sh restore", commands(CI["jobs"]["multiarch"]))
        (self.work / "VERSION").write_text('VERSION="0.0.1"\n')
        golden = self.work / "internal/golden/testdata/scenarios.json"
        golden.parent.mkdir(parents=True)
        golden.write_text('[{"name":"apt-test-reboot-zh","hash":"fixture"}]')
        for emulator in ("aarch64", "ppc64le", "s390x"):
            stub = self.work / f"qemu-{emulator}-static"
            stub.write_text('#!/bin/bash\nexec "$@"\n')
            stub.chmod(0o755)
        runtime = br"""#!/bin/bash
set -eu
if [[ "$1" == --version ]]; then
    echo 'security-update-notify 0.0.1'
    if [[ "$0" == *-s390x ]]; then
        case "${FAULT:-}" in
            failed) exit 9 ;;
            extra) echo ;;
        esac
    fi
    exit 0
fi
state="${SECURITY_UPDATE_NOTIFY_STATE_DIR:?}"
[[ "$state" == "${SECURITY_UPDATE_NOTIFY_ENV%/*}/state-${0##*-}" && -d "$state" && ! -e "$state/used" ]]
touch "$state/used"
printf 'HASH\tfixture\n'
"""
        top = "security-update-notify-0.0.1"
        (self.work / "dist").mkdir()
        arches = ["amd64", "arm64", "386", "ppc64le", "s390x"]
        with tarfile.open(self.work / "dist" / (top + ".tar.gz"), "w:gz") as tar:
            for arch in arches:
                info = tarfile.TarInfo(f"{top}/files/security-update-notify-linux-{arch}")
                info.mode, info.size = 0o755, len(runtime)
                tar.addfile(info, io.BytesIO(runtime))

        gate = ROOT / "build/multiarch-test.sh"
        identity = {}
        if os.geteuid() == 0:
            refused = self.bash('bash "$GATE" package', GATE=str(gate))
            self.assertEqual(refused.returncode, 2, refused.stderr)
            self.assertIn("non-root", refused.stderr)
            # Allow the unprivileged child to read these generated fixtures
            # even when the caller uses a restrictive umask.
            for path in self.work.rglob("*"):
                path.chmod(0o755 if path.is_dir() or path.name.startswith("qemu-") else 0o644)
            self.work.chmod(0o755)
            identity = dict(user=65534, group=65534, extra_groups=[])

        def run_gate(fault):
            return subprocess.run(
                ["bash", "-s", "--", "package"], input=gate.read_text(), cwd=self.work,
                text=True, capture_output=True, timeout=15, **identity,
                env={"PATH": ".:/usr/bin:/bin", "SECURITY_UPDATE_NOTIFY_STATE_DIR": "/unused", "FAULT": fault},
            )

        p = run_gate("")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), [f"OK linux/{arch} fixture" for arch in arches])
        for fault in ("failed", "extra"):
            with self.subTest(fault=fault):
                p = run_gate(fault)
                self.assertNotEqual(p.returncode, 0, p.stdout)
                self.assertNotIn("OK linux/s390x", p.stdout)

    def test_latest_requires_verified_bootstrap(self):
        # Stub the GitHub API. No publication or SSH step is executed.
        body = step(MIRROR["jobs"]["verify-and-sync"], "check_latest")
        script = 'gh() { echo "$LATEST"; }\n' + body
        out = self.work / "env"
        for latest, present, verified, expected in [
            ("v3.5.0", "1", "1", "1"), ("v3.5.1", "1", "1", "0"),
            ("v3.5.0", "0", "1", None), ("v3.5.0", "1", "0", None),
        ]:
            out.write_text("")
            p = self.bash(script, GITHUB_REPOSITORY="example/repo", TAG="v3.5.0", LATEST=latest,
                          BOOTSTRAP_PRESENT=present, HIGH_ASSURANCE_BOOTSTRAP=verified,
                          BOOTSTRAP_SIGNATURE_ASSET="sun.sh.asc", GITHUB_ENV=str(out))
            self.assertEqual(p.returncode == 0, expected is not None, p.stderr)
            self.assertEqual(out.read_text(), "" if expected is None else
                             f"UPDATE_LATEST={expected}\nSTABLE_BOOTSTRAP_UPDATED={expected}\n")

    def test_documented_lifecycle_uses_fresh_package(self):
        # Run both guides with a synthetic clean clone, builder and Docker CLI.
        fixtures = r"""
git() {
    case "$1" in
        status) ;;
        rev-parse) echo example-commit ;;
        clone) mkdir "${!#}" ;;
        show) echo 123456 ;;
        *) return 2 ;;
    esac
}
go() {
    [[ "$*" == *"package --sign off"* && "${!#}" == "$PWD/dist" ]]
    mkdir dist
    (cd dist && echo fresh >security-update-notify-test.tar.gz &&
     sha256sum security-update-notify-test.tar.gz >security-update-notify-test.tar.gz.sha256)
}
docker() {
    [[ "$*" == *" -v $PWD:/src:ro "* && "$(cat dist/security-update-notify-test.tar.gz)" == fresh ]]
    printf '%s\n' "${!#}" >>"$GATE_LOG"
}
"""
        log = self.work / "gates"
        for page in ("development.md", "development.en.md"):
            doc = (ROOT / "docs" / page).read_text()
            block, = (part.split("```", 1)[0] for part in doc.split("```bash\n")[1:]
                      if 'package_commit=' in part.split("```", 1)[0])
            log.write_text("")
            p = self.bash(fixtures + block, GATE_LOG=str(log))
            self.assertEqual(p.returncode, 0, (page, p.stderr))
            self.assertEqual(log.read_text().splitlines(),
                             [f"/src/build/{gate}-test.sh" for gate in ("compat", "rollback", "interactive")])

    def check_archive(self, version, with_docs, omit=None):
        top = "security-update-notify-" + version
        contents = {name: b"fixture" for name in (
            ".env.example", "CHANGELOG.md", "LICENSE", "README.md", "README.en.md", "sun.sh",
            "files/needrestart-report-only.conf", "files/release-signing.pub.asc",
            "files/security-update-notify.logrotate", "files/security-update-notify.service",
        )}
        contents["VERSION"] = contents["files/security-update-notify"] = f'VERSION="{version}"\n'.encode()
        contents["install.sh"] = runpy.run_path(str(VERIFIER))["COMPATIBILITY_INSTALL_SHIM"]
        contents[""] = contents["files"] = None
        if with_docs:
            contents["docs"] = None
            contents["docs/go-port.md"] = b"doc"
            for page in ("development", "installation", "operations", "releasing", "security"):
                for suffix in (".md", ".en.md"):
                    contents["docs/" + page + suffix] = b"doc"
        for arch, elf_class, endian, machine in (
            ("amd64", 2, 1, 62), ("arm64", 2, 1, 183), ("386", 1, 1, 3),
            ("ppc64le", 2, 1, 21), ("s390x", 2, 2, 22),
        ):
            elf = b"\x7fELF" + bytes([elf_class, endian]) + bytes(12)
            contents["files/security-update-notify-linux-" + arch] = elf + machine.to_bytes(2, "little" if endian == 1 else "big")
        if omit:
            del contents[omit]
        path = self.work / "test.tar.gz"
        with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name, data in sorted(contents.items()):
                    info = tarfile.TarInfo(f"{top}/{name}" if name else top)
                    if data is None:
                        info.type, info.mode = tarfile.DIRTYPE, 0o755
                        tar.addfile(info)
                    else:
                        info.size = len(data)
                        info.mode = 0o755 if name.endswith(".sh") or "-linux-" in name else 0o644
                        tar.addfile(info, io.BytesIO(data))
        return subprocess.run([sys.executable, "-I", VERIFIER, path, version, "0"],
                              capture_output=True, text=True, timeout=15)

    def test_exact_archive_formats(self):
        for version in ("3.0.0", "3.0.1", "3.0.2", "3.1.0", "3.1.1", "3.3.4"):
            docs = version in ("3.1.1", "3.3.4")
            with self.subTest(version=version):
                good = self.check_archive(version, docs)
                self.assertEqual(good.returncode, 0, good.stderr)
                for invalid in (self.check_archive(version, not docs),
                                self.check_archive(version, docs, "docs/security.md" if docs else "README.md")):
                    self.assertNotEqual(invalid.returncode, 0)
                    self.assertIn("allowlist/order mismatch", invalid.stderr)


class ReleaseWorkflowTests(unittest.TestCase):
    release = CI["jobs"]["verify-signed-release"]
    verify = MIRROR["jobs"]["verify-release"]
    deploy = MIRROR["jobs"]["verify-and-sync"]

    def assert_order(self, job, *required):
        ids = [s["id"] for s in job["steps"] if s.get("id") in required]
        self.assertEqual(ids, list(required))

    def test_trusted_workflow_checkout(self):
        for job, ref in ((self.release, "${{ github.event.release.tag_name }}"),
                         (self.verify, "${{ github.event.workflow_run.head_sha || inputs.tag }}"),
                         (self.deploy, None)):
            checkouts = [s["with"] for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@")]
            self.assertEqual(len(checkouts), 1 if ref is None else 2)
            self.assertEqual(checkouts[0]["ref"], "${{ github.workflow_sha }}")
            for checkout in checkouts:
                self.assertEqual(checkout["persist-credentials"], "false")
            if ref:
                self.assertEqual(checkouts[1]["ref"], ref)
                self.assertEqual(checkouts[1]["path"], "released-source")
                self.assertNotIn("environment", job)
            self.assertNotIn("GH_TOKEN", job.get("env", {}))
            self.assertNotIn("python3 released-source/", commands(job))
            self.assertNotIn("gpg --batch", commands(job))
        self.assertEqual(MIRROR["on"]["workflow_run"]["workflows"], ["CI"])
        self.assertNotIn("release", MIRROR["on"])
        self.assertNotIn("GH_TOKEN", MIRROR.get("env", {}))
        binding = next(s for s in self.verify["steps"] if s.get("id") == "bind_tag")
        self.assertEqual(binding["env"]["EXPECTED_HEAD_SHA"], "${{ github.event.workflow_run.head_sha }}")
        for token in ('"$GITHUB_REF" != "refs/heads/main"', '"$peeled_sha" == "$released_sha"',
                      'compare/$TRUSTED_WORKFLOW_SHA...$default_sha', 'compare/$released_sha...$default_sha',
                      '"$workflow_ancestry" == "identical"', '"$ancestry" == "identical"',
                      '"$released_sha" == "$EXPECTED_HEAD_SHA"'):
            self.assertIn(token, binding["run"])
        self.assertNotIn("${peeled_sha:-$direct_sha}", commands(self.verify))
        self.assertNotIn("tag_sha=", commands(self.verify))

    def test_shared_bounded_downloader(self):
        body = (ROOT / "build/download-limited.sh").read_text()
        for token in ("resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))",
                      "/usr/bin/env -i PATH=/usr/bin:/bin", "/usr/bin/timeout --signal=TERM --kill-after=5s 180s",
                      "/usr/bin/curl --disable --fail --location", '--max-filesize "$limit"',
                      "--proto '=https' --proto-redir '=https'", '--output "$part" "$url"'):
            self.assertIn(token, body)
        for job, ids in ((self.release, ["fetch_assets"]), (self.verify, ["fetch_assets"]),
                         (self.deploy, ["readback_tag", "publish_bootstrap", "publish_manifest"])):
            body = commands(job)
            self.assertNotIn("gh release download", body)
            self.assertNotIn("curl ", body)
            for key in ids:
                self.assertIn("/bin/bash -p build/download-limited.sh ", step(job, key))

    def test_runtime_verification(self):
        self.assert_order(self.release, "release_io", "fetch_assets", "verify_assets")
        self.assert_order(self.verify, "validate_tag", "check_immutable", "bind_tag", "runtime_tools",
                          "fetch_assets", "verify_assets", "verify_runtimes", "bundle", "upload")
        for token in ("input exceeds byte limit", "/usr/bin/env -i LC_ALL=C PATH=/usr/bin:/bin",
                      '/usr/bin/timeout --signal=TERM --kill-after=5s 15s "$runtime" --version',
                      '/usr/bin/python3 -I "$RUNNER_TEMP/write-limited.py" 4096 "$runtime_version_part"',
                      'gpg --no-options --batch --status-fd=1 --verify'):
            self.assertIn(token, commands(self.release))
        self.assertIn('gpg --no-options --batch --status-fd=1', step(self.verify, "verify_assets"))
        for token in ("/usr/bin/qemu-aarch64-static", 'readelf -W -l "$runtime"', "env -i LC_ALL=C PATH=/usr/bin:/bin",
                      "runtime output exceeds byte limit", '"$(wc -c < "$output")" -eq "$((${#expected} + 1))"'):
            self.assertIn(token, step(self.verify, "verify_runtimes"))

    def test_publication_order(self):
        self.assertEqual(self.deploy["needs"], "verify-release")
        self.assertEqual(self.deploy["environment"], "release-mirror")
        self.assertEqual(self.deploy["concurrency"], {"group": "signed-release-mirror-stable", "cancel-in-progress": "false"})
        self.assert_order(self.deploy, "verify_bundle", "verify_signatures", "ssh_setup", "publish_tag",
                          "readback_tag", "check_latest", "publish_bootstrap", "publish_manifest", "ssh_cleanup")
        self.assertIn('cmp "deploy/$TAG/$asset" "public-check/$asset"', step(self.deploy, "readback_tag"))
        self.assertIn('RSYNC_RSH=ssh ', step(self.deploy, "ssh_setup"))
        for token in ("mirror-lock.sh", "REMOTE_SCRIPT", "coproc ", "flock ", "ssh_command=",
                      "\nssh -i ", "bash --noprofile", "PUBLISH_SUN", "PUBLISH_LATEST"):
            self.assertNotIn(token, commands(self.deploy))
        for key, flag, filename in (("publish_bootstrap", "STABLE_BOOTSTRAP_UPDATED", "sun.sh"),
                                    ("publish_manifest", "UPDATE_LATEST", "latest.json")):
            item = next(s for s in self.deploy["steps"] if s.get("id") == key)
            self.assertEqual(item["if"], f"env.{flag} == '1'")
            body = item["run"]
            self.assertNotIn("release-signing.pub.asc", body)
            self.assertEqual(body.count("rsync --archive --checksum --delay-updates --chmod=F644"), 1)
            self.assertLess(body.index("rsync "), body.index("build/download-limited.sh"))
            self.assertLess(body.index("build/download-limited.sh"), body.index("cmp "))
            self.assertIn(f"$MIRROR_BASE_URL/{filename}?run=$GITHUB_RUN_ID&attempt=$GITHUB_RUN_ATTEMPT", body)
        canary = MIRROR["jobs"]["public-canary"]
        self.assertEqual(canary["needs"], "verify-and-sync")
        self.assertEqual(canary["uses"], "./.github/workflows/live-canary.yml")
        live = workflow("live-canary.yml")
        self.assertIn("workflow_call", live["on"])
        self.assertNotIn("workflow_run", live["on"])
        self.assertNotIn("concurrency", live)


if __name__ == "__main__":
    unittest.main()
