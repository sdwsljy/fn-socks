"""fnOS 上架规范回归测试：防止 manifest / 权限 / 运行时配置被改回不合规状态。"""

import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_manifest():
    values = {}
    for line in (ROOT / "manifest").read_text(encoding="utf-8").splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def png_size(path):
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError("%s 不是 PNG" % path)
    return struct.unpack(">II", data[16:24])


class TestFnosPackaging(unittest.TestCase):
    def test_display_name_and_description(self):
        manifest = read_manifest()
        self.assertEqual(manifest.get("display_name"), "SOCKS 代理")
        desc = manifest.get("desc", "")
        self.assertGreater(len(desc), 120)
        for keyword in ("SOCKS5", "HTTP", "sing-box", "vmess", "hysteria2", "tuic"):
            self.assertIn(keyword, desc)

    def test_runs_as_package_user(self):
        privilege = json.loads((ROOT / "config" / "privilege").read_text(encoding="utf-8"))
        self.assertEqual(privilege["defaults"]["run-as"], "package")

    def test_manifest_uses_official_runtime_and_port_check(self):
        manifest = read_manifest()
        self.assertEqual(manifest.get("install_dep_apps"), "python312")
        self.assertEqual(manifest.get("checkport"), "true")
        self.assertEqual(manifest.get("disable_authorization_path"), "true")
        self.assertGreaterEqual(manifest.get("os_min_version", ""), "1.1.3100")
        self.assertNotEqual(manifest.get("install_type"), "root")

    def test_desktop_entry_is_admin_only(self):
        ui = json.loads((ROOT / "app" / "ui" / "config").read_text(encoding="utf-8"))
        entry = ui[".url"]["fn-socks.main"]
        self.assertFalse(entry["allUsers"])
        self.assertEqual(entry["control"]["accessPerm"], "readonly")

    def test_package_icons_have_official_dimensions(self):
        self.assertEqual(png_size(ROOT / "ICON.PNG"), (64, 64))
        self.assertEqual(png_size(ROOT / "ICON_256.PNG"), (256, 256))
        self.assertEqual(png_size(ROOT / "app" / "ui" / "images" / "icon_64.png"), (64, 64))
        self.assertEqual(png_size(ROOT / "app" / "ui" / "images" / "icon_256.png"), (256, 256))

    def test_install_verifies_core_before_executing_it(self):
        verify = (ROOT / "cmd" / "verify_app").read_text(encoding="utf-8")
        self.assertLess(verify.index("ACTUAL="), verify.index('"$SB" version'))

    def test_core_is_bundled_in_app_payload(self):
        core = ROOT / "app" / "bin" / "sing-box"
        self.assertTrue(core.is_file(), "app/bin/sing-box 必须随包提供")
        self.assertGreater(core.stat().st_size, 1_000_000)
        self.assertTrue((ROOT / "app" / "bin" / "sing-box.sha256").is_file())

    def test_install_init_does_not_check_files_before_extraction(self):
        install = (ROOT / "cmd" / "install_init").read_text(encoding="utf-8")
        self.assertNotIn("bin/sing-box", install)
        self.assertNotIn("www/index.html", install)
        for name in ("install_callback", "upgrade_callback"):
            callback = (ROOT / "cmd" / name).read_text(encoding="utf-8")
            self.assertIn("verify_app", callback)

    def test_health_probe_does_not_require_curl(self):
        main = (ROOT / "cmd" / "main").read_text(encoding="utf-8")
        self.assertIn("probe_http", main)
        self.assertIn("urllib.request", main)

    def test_lifecycle_uses_python312_path_and_no_apt(self):
        main = (ROOT / "cmd" / "main").read_text(encoding="utf-8")
        install = (ROOT / "cmd" / "install_init").read_text(encoding="utf-8")
        self.assertIn("/var/apps/python312/target/bin", main)
        self.assertNotIn("apt-get", main)
        self.assertNotIn("apt-get", install)
        self.assertIn("install_dep_apps", read_manifest())

    def test_install_prepares_writable_data_dir(self):
        install = (ROOT / "cmd" / "install_init").read_text(encoding="utf-8")
        self.assertIn('mkdir -p "$PKGVAR"', install)
        self.assertIn('chown -R "$TRIM_USERNAME" "$PKGVAR"', install)
        # install_init 早于 fnOS 初始化数据目录；此时目录可能还是 root 所有，
        # 不能据此判定安装失败，可写性由应用启动时的 ensure_dirs 检查。
        self.assertNotIn('test -w "$PKGVAR"', install)
        for name in ("install_callback", "upgrade_callback"):
            callback = (ROOT / "cmd" / name).read_text(encoding="utf-8")
            self.assertIn('mkdir -p "$TRIM_PKGVAR"', callback)
            self.assertIn('chown -R "$TRIM_USERNAME" "$TRIM_PKGVAR"', callback)

    def test_token_can_be_read_from_cmd_main(self):
        main = (ROOT / "cmd" / "main").read_text(encoding="utf-8")
        self.assertIn('TOKEN_FILE="$DATA_DIR/auth_token"', main)
        self.assertIn("token)", main)
        self.assertIn("cat \"$TOKEN_FILE\"", main)
        self.assertIn("SHARE_TOKEN", main)
        self.assertIn("auth_token.txt", main)

    def test_declares_data_share_for_token_copy(self):
        resource = json.loads((ROOT / "config" / "resource").read_text(encoding="utf-8"))
        shares = resource.get("data-share", {}).get("shares", [])
        self.assertEqual([s.get("name") for s in shares], ["fn-socks"])


if __name__ == "__main__":
    unittest.main()
