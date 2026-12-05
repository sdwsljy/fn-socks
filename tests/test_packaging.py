"""fnOS 上架规范回归测试：防止 manifest / 权限 / 运行时配置被改回不合规状态。"""

import json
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


class TestFnosPackaging(unittest.TestCase):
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

    def test_lifecycle_uses_python312_path_and_no_apt(self):
        main = (ROOT / "cmd" / "main").read_text(encoding="utf-8")
        install = (ROOT / "cmd" / "install_init").read_text(encoding="utf-8")
        self.assertIn("/var/apps/python312/target/bin", main)
        self.assertNotIn("apt-get", main)
        self.assertNotIn("apt-get", install)
        self.assertIn("install_dep_apps", read_manifest())


if __name__ == "__main__":
    unittest.main()
