#!/bin/bash
# 在 Linux/macOS 上构建 fnOS 应用包（.fpk）
# 依赖: fnpack (https://developer.fnnas.com/docs/cli/fnpack) + python3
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

if command -v fnpack >/dev/null 2>&1; then
  fnpack build .
else
  echo "未找到 fnpack，请先安装："
  echo "  curl -fsSL -o /usr/local/bin/fnpack https://static2.fnnas.com/fnpack/fnpack-1.2.3-linux-amd64"
  echo "  chmod +x /usr/local/bin/fnpack"
  exit 1
fi
