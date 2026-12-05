import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WWW = ROOT / "app" / "www"


class TestWebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (WWW / "index.html").read_text(encoding="utf-8")
        cls.js = (WWW / "js" / "app.js").read_text(encoding="utf-8")
        cls.css = (WWW / "css" / "app.css").read_text(encoding="utf-8")

    def test_all_js_ids_exist(self):
        js_ids = set(re.findall(r'\$\("#([A-Za-z0-9_-]+)"\)', self.js))
        html_ids = set(re.findall(r'\bid="([A-Za-z0-9_-]+)"', self.html))
        self.assertTrue(js_ids)
        self.assertEqual(sorted(js_ids - html_ids), [])

    def test_nav_views_complete(self):
        views = set(re.findall(r'data-view="([a-z]+)"', self.html))
        self.assertEqual(views, {"overview", "subs", "nodes", "socks", "logs"})
        for view in views:
            self.assertIn(f'id="view-{view}"', self.html)

    def test_assets_are_local(self):
        self.assertIn('href="css/app.css"', self.html)
        self.assertIn('src="js/app.js"', self.html)
        self.assertNotIn("@import", self.css)
        self.assertNotRegex(self.css, r"url\(\s*['\"]?https?://")
        self.assertNotIn("<script src=\"http", self.html)

    def test_responsive_rules_exist(self):
        for width in ("1120px", "900px", "680px", "480px"):
            self.assertIn(f"max-width: {width}", self.css)

    def test_version_label_matches_manifest(self):
        manifest = (ROOT / "manifest").read_text(encoding="utf-8")
        version = re.search(r"^version=(.+)$", manifest, re.MULTILINE).group(1).strip()
        self.assertIn(f"v{version}", self.html)

    def test_critical_ids_present(self):
        for element_id in (
            "nav", "view-title", "core-pill", "core-state",
            "ov-core", "ov-port", "ov-nodes", "ov-subs",
            "sub-tbody", "node-tbody", "proxy-list", "log-box",
            "proxy-modal", "modal-sub", "modal-import", "modal-login",
            "toast-wrap",
        ):
            self.assertIn(f'id="{element_id}"', self.html)


if __name__ == "__main__":
    unittest.main()
