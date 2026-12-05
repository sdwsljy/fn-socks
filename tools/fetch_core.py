#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""下载并校验 sing-box 官方 Linux 核心，供 fnOS 打包使用。

仓库不直接提交 30MB+ 的二进制；构建时固定版本并按 sha256 校验，避免供应链风险。
"""
import argparse
import hashlib
import os
import platform
import shutil
import sys
import tarfile
import tempfile
import urllib.request

VERSION = "1.14.7"
BASE_URL = "https://github.com/SagerNet/sing-box/releases/download/v{version}"
# 官方 release asset 的 sha256（tar.gz），来源 GitHub Releases API。
CHECKSUMS = {
    "amd64": "f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a",
    "arm64": "281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a",
}


def detect_arch():
    machine = (platform.machine() or "").lower()
    if machine in ("x86_64", "amd64", "x64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    raise SystemExit("不支持的构建架构: %s（仅支持 amd64/arm64）" % machine)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "fn-socks-build/1.0"})
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as out:
        total = 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)
            sys.stderr.write("\r下载核心: %.1f MB" % (total / 1024.0 / 1024.0))
            sys.stderr.flush()
    sys.stderr.write("\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="fetch sing-box core for fn-socks")
    parser.add_argument("--version", default=VERSION)
    parser.add_argument("--arch", default="auto", choices=("auto", "amd64", "arm64"))
    parser.add_argument("--dest", default=os.path.join("app", "bin"))
    parser.add_argument("--force", action="store_true", help="即使目标已存在也重新下载")
    args = parser.parse_args(argv)

    arch = detect_arch() if args.arch == "auto" else args.arch
    if args.version != VERSION:
        raise SystemExit(
            "版本 %s 与内置校验值版本 %s 不一致，请先同步更新 CHECKSUMS" % (args.version, VERSION)
        )
    expected = CHECKSUMS.get(arch)
    if not expected:
        raise SystemExit("没有内置 %s 架构的校验值，请显式更新 tools/fetch_core.py" % arch)
    dest_dir = os.path.abspath(args.dest)
    dest = os.path.join(dest_dir, "sing-box")
    if os.path.isfile(dest) and not args.force:
        print("核心已存在，跳过下载: %s" % dest)
        return 0
    os.makedirs(dest_dir, exist_ok=True)

    name = "sing-box-%s-linux-%s.tar.gz" % (args.version, arch)
    url = BASE_URL.format(version=args.version) + "/" + name
    with tempfile.TemporaryDirectory(prefix="fn-socks-core-") as td:
        archive = os.path.join(td, name)
        print("下载 %s" % url)
        download(url, archive)
        actual = sha256_file(archive)
        if actual != expected:
            raise SystemExit("sha256 校验失败：期望 %s，实际 %s" % (expected, actual))
        with tarfile.open(archive, "r:gz") as tar:
            member = next(
                (m for m in tar.getmembers()
                 if m.isfile() and os.path.basename(m.name) == "sing-box"),
                None,
            )
            if member is None:
                raise SystemExit("压缩包中未找到 sing-box 可执行文件")
            src = tar.extractfile(member)
            if src is None:
                raise SystemExit("无法读取 sing-box 可执行文件")
            tmp_bin = dest + ".tmp"
            with src, open(tmp_bin, "wb") as out:
                shutil.copyfileobj(src, out)
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, dest)

    binary_hash = sha256_file(dest)
    with open(os.path.join(dest_dir, "sing-box.sha256"), "w", encoding="utf-8") as f:
        f.write("%s  sing-box\n" % binary_hash)
    print("已安装 %s (sha256 %s)" % (dest, binary_hash))
    return 0


if __name__ == "__main__":
    sys.exit(main())
