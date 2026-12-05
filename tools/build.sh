#!/bin/bash
# 在 Linux/macOS 上构建 fnOS 应用包（.fpk）
# 依赖: fnpack >= 1.3.3 (https://developer.fnnas.com/docs/cli/fnpack) + python3
#
# 正式发布（默认签名）:
#   fnpack cert import -key developer.key -crt developer.crt
#   ./tools/build.sh
#
# 临时本地调试（不签名，不能上架）:
#   FN_SOCKS_NOSIGN=1 ./tools/build.sh
#
# 也可显式指定证书:
#   FN_SOCKS_KEY=developer.key FN_SOCKS_CERT=developer.crt ./tools/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"
if [ ! -f app/bin/sing-box ]; then
  echo "未找到 app/bin/sing-box，开始下载官方核心..."
  "$PYTHON" tools/fetch_core.py --dest app/bin
fi
chmod +x app/bin/sing-box

# 核对二进制完整性，防止提交/缓存了错误架构或损坏的核心。
if [ ! -f app/bin/sing-box.sha256 ]; then
  echo "缺少 app/bin/sing-box.sha256，请重新执行: $PYTHON tools/fetch_core.py --force --dest app/bin" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  (cd app/bin && sha256sum -c sing-box.sha256)
elif command -v shasum >/dev/null 2>&1; then
  (cd app/bin && shasum -a 256 -c sing-box.sha256)
else
  echo "未找到 sha256sum/shasum，无法校验核心完整性" >&2
  exit 1
fi

chmod +x cmd/* tools/*.py tools/*.sh 2>/dev/null || true

if ! command -v fnpack >/dev/null 2>&1; then
  echo "未找到 fnpack，请先安装："
  echo "  curl -fsSL -o /usr/local/bin/fnpack https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64"
  echo "  chmod +x /usr/local/bin/fnpack"
  exit 1
fi

if [ "${FN_SOCKS_NOSIGN:-0}" = "1" ]; then
  echo "警告: 使用 --nosign 构建，仅用于本地调试，不能提交应用中心。" >&2
  fnpack build --nosign .
  exit $?
fi

SIGN_ARGS=()
if [ -n "${FN_SOCKS_KEY:-}" ] || [ -n "${FN_SOCKS_CERT:-}" ]; then
  if [ -z "${FN_SOCKS_KEY:-}" ] || [ -z "${FN_SOCKS_CERT:-}" ]; then
    echo "FN_SOCKS_KEY 与 FN_SOCKS_CERT 必须同时提供" >&2
    exit 1
  fi
  SIGN_ARGS+=(--key "$FN_SOCKS_KEY" --cert "$FN_SOCKS_CERT")
fi

# 不传 --key/--cert 时，fnpack 使用 fnpack cert import 导入的本地证书。
fnpack build "${SIGN_ARGS[@]}" .
