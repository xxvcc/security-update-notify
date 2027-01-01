# 开发与本地验证

[English](development.en.md) | [返回 README](../README.md)

本页只面向贡献者和维护者。普通安装和日常运维不需要执行这些命令。以下门禁必须在完整 Git 源码检出中运行；签名发行归档刻意不包含 `cmd/`、`internal/`、`build/` 或 workflow 源文件。

运行 CI 分类测试需要 Python 3 和 PyYAML。Debian 和 Ubuntu 可使用 `python3-yaml`。

## 验证源码变更

以下门禁可以在仍有未提交变更的源码目录运行：

```bash
set -euo pipefail
for script in sun.sh build/*.sh; do
  bash -n "$script"
done
shellcheck -s bash -S info sun.sh build/*.sh
unformatted="$(find cmd internal -type f -name '*.go' -print0 | sort -z | xargs -0 gofmt -l)"
test -z "$unformatted"
git diff --check
git diff --check "$(git hash-object -t tree /dev/null)" HEAD --
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.7.0 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...
coverage_file="$(mktemp /tmp/security-update-notify-coverage.XXXXXX)"
trap 'rm -f -- "$coverage_file"' EXIT
go test -race -covermode=atomic -coverprofile="$coverage_file" ./...
total="$(go tool cover -func="$coverage_file" | awk '/^total:/ {sub(/%$/, "", $3); print $3}')"
awk -v total="$total" 'BEGIN { exit !(total + 0 >= 75.0) }'
build/archive-safety-test.sh
python3 -I build/ci-gates-test.py
build/reproducibility-check.sh linux amd64
rm -f -- "$coverage_file"
trap - EXIT
```

`build/runtime-lock-test.sh` 必须以非 root 身份运行。普通用户可以直接执行它；维护 shell 为 root 时，先把当前
工作树复制到 `/tmp` 的隔离目录，再以无特权 UID/GID 65534 运行，不能对原工作树递归改所有者：

```bash
set -euo pipefail
if (( EUID == 0 )); then
  runtime_gate="$(mktemp -d /tmp/security-update-notify-runtime-gate.XXXXXX)"
  chmod 0700 "$runtime_gate"
  trap 'rm -rf -- "$runtime_gate"' EXIT
  source_root="$(pwd -P)"
  source_candidates="$runtime_gate/source-candidates"
  source_list="$runtime_gate/source-files"
  git ls-files --cached --others --exclude-standard -z >"$source_candidates"
  : >"$source_list"
  while IFS= read -r -d '' source; do
    [[ "$source" != /* && "$source" != .. && "$source" != ../* ]]
    if [[ ! -e "$source" && ! -L "$source" ]]; then
      continue
    fi
    [[ -f "$source" && ! -L "$source" ]]
    resolved_source="$(realpath -e -- "$source")"
    [[ "$resolved_source" == "$source_root/$source" ]]
    printf '%s\0' "$source" >>"$source_list"
  done <"$source_candidates"
  install -d "$runtime_gate/src"
  rsync -a --from0 --files-from="$source_list" --relative \
    ./ "$runtime_gate/src/"
  install -d "$runtime_gate/home" "$runtime_gate/cache" \
    "$runtime_gate/gomod" "$runtime_gate/tmp"
  chown -R 65534:65534 "$runtime_gate"
  setpriv --reuid=65534 --regid=65534 --clear-groups \
    env HOME="$runtime_gate/home" GOCACHE="$runtime_gate/cache" \
      GOMODCACHE="$runtime_gate/gomod" TMPDIR="$runtime_gate/tmp" \
      "$runtime_gate/src/build/runtime-lock-test.sh"
  rm -rf -- "$runtime_gate"
  trap - EXIT
else
  build/runtime-lock-test.sh
fi
```

## 验证干净的发布提交

发布打包器会拒绝未提交的发布源。提交后在工作区干净的精确发布提交上单独运行 unsigned 打包门禁，不要复用
仓库内可能含有旧文件的 `dist/`：

```bash
set -euo pipefail
[[ -z "$(git status --porcelain=v1)" ]]
package_commit="$(git rev-parse HEAD)"
package_work="$(mktemp -d /tmp/security-update-notify-package.XXXXXX)"
trap 'rm -rf -- "$package_work"' EXIT
git clone --no-tags --depth 1 "file://$(pwd -P)" "$package_work/source"
(
  cd "$package_work/source"
  [[ "$(git rev-parse HEAD)" == "$package_commit" ]]
  package_epoch="$(git show -s --format=%ct HEAD)"
  go run ./cmd/sun-release package --sign off \
    --source-date-epoch "$package_epoch" --dist "$package_work/source/dist"
  [[ "$(find dist -mindepth 1 -maxdepth 1 -type f | wc -l)" -eq 2 ]]
  (cd dist && sha256sum -c security-update-notify-*.tar.gz.sha256)
  printf 'commit %s\n' "$package_commit"
  sha256sum dist/security-update-notify-*.tar.gz
  for gate in compat rollback interactive; do
    docker run --rm -e SUN_CONTAINER_TEST=1 -v "$PWD:/src:ro" debian:12 bash "/src/build/$gate-test.sh"
  done
)
rm -rf -- "$package_work"
trap - EXIT
```

这三项 Debian 容器测试需要用同一份源码构建的归档。提交后按上面的步骤构建，挂载只读的隔离克隆，并记录输出的提交号和归档 SHA-256 摘要。

无签名门禁与 CI 一样，在不带发布 tag 引用的独立浅克隆中验证精确源码提交。正式带 tag 的检出仍会拒绝 `--sign off`；发布时必须执行签名发布流程。

`build/compat-test.sh`、`build/rollback-test.sh`、`build/interactive-test.sh`、`build/rocky-bootstrap-test.sh`、`build/rpm-best-effort-test.sh` 和 `build/dnf5-versionlock-test.sh` 会修改系统路径，只能在一次性 Docker 容器中运行，禁止直接在宿主机执行。正式发布还必须完成 CI 的五架构实跑、恶意归档、签名和公开资产复验门禁。

CI 会对纯文档变更运行文档结构和版本绑定快速门禁；源码、构建脚本、workflow 或发布输入变化仍运行完整质量、发行版生命周期和五架构门禁。具体架构与门禁不变量见 [3.x Go 架构](go-port.md)。

RPM 和尽力支持 APT 的 CI 容器通过 `build/container-lifecycle-test.sh compat|rollback|rocky-bootstrap` 调用原生命周期脚本。
包装器在任何系统路径写入前检查一次性容器与只读 `/src`。Debian 11 使用官方 archive HTTPS 源，并要求将宿主公共 CA bundle
只读挂载到 `/sun-test-ca-certificates.crt`；这只验证历史系统兼容性，不代表仍有持续安全支持。Fedora 44 仅在测试容器中关闭
zchunk，以避开元数据分块传输阻塞。TLS、签名、校验和与 APT 过期检查保持开启；这些设置不进入安装器或用户主机。
Ubuntu 生命周期容器还会停用镜像专有的 `docker-disable-periodic-update` 配置，使测试能启用周期更新；产品安装器不会删除该文件或绕过实际生效的 APT 总开关检查。

## 相关文档

- [发布维护流程](releasing.md)
- [3.x Go 架构](go-port.md)
