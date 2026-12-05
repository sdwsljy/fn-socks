# -*- coding: utf-8 -*-
"""访问令牌落盘/重建回归测试。"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.server import main as app_main


class _Logger(object):
    def __init__(self):
        self.messages = []

    def info(self, msg):
        self.messages.append(("info", msg))

    def warn(self, msg):
        self.messages.append(("warn", msg))

    def error(self, msg):
        self.messages.append(("error", msg))


class TestAuthToken(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = self.tmp.name
        self.args = app_main.build_parser().parse_args(["--data-dir", self.data_dir])
        self.log = _Logger()

    def tearDown(self):
        self.tmp.cleanup()

    def _resolve(self):
        return app_main._resolve_auth_token(self.args, self.data_dir, self.log)

    def test_creates_token_file(self):
        token = self._resolve()
        path = os.path.join(self.data_dir, "auth_token")
        self.assertTrue(token)
        self.assertTrue(os.path.isfile(path))
        with open(path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), token)
        self.assertFalse(os.path.exists(path + ".tmp"))

    def test_reuses_existing_token(self):
        path = os.path.join(self.data_dir, "auth_token")
        with open(path, "w", encoding="utf-8") as f:
            f.write("existing-token")
        self.assertEqual(self._resolve(), "existing-token")

    def test_rebuilds_empty_token(self):
        path = os.path.join(self.data_dir, "auth_token")
        with open(path, "w", encoding="utf-8") as f:
            f.write("")
        token = self._resolve()
        self.assertTrue(token)
        with open(path, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), token)

    def test_write_failure_raises_instead_of_running_without_token(self):
        with mock.patch.object(app_main.os, "open", side_effect=OSError("permission denied")):
            with self.assertRaises(RuntimeError) as ctx:
                self._resolve()
        self.assertIn("无法创建访问令牌文件", str(ctx.exception))

    def test_logs_absolute_token_path(self):
        self._resolve()
        joined = "\n".join(msg for _, msg in self.log.messages)
        self.assertIn(os.path.join(self.data_dir, "auth_token"), joined)

    def test_publishes_token_copy_to_data_share(self):
        share = os.path.join(self.tmp.name, "share")
        os.makedirs(share)
        # 模拟 1.1.4 留在共享目录的无扩展名旧副本
        with open(os.path.join(share, "auth_token"), "w", encoding="utf-8") as f:
            f.write("old-token")
        with mock.patch.dict(os.environ, {"TRIM_DATA_SHARE_PATHS": share}):
            target = app_main._publish_token_to_share("shared-token", self.log)
        self.assertEqual(target, os.path.join(share, "auth_token.txt"))
        with open(target, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "shared-token")
        self.assertFalse(os.path.exists(os.path.join(share, "auth_token")))
        self.assertTrue(os.path.isfile(os.path.join(share, "登录令牌说明.txt")))
        self.assertFalse(os.path.exists(target + ".tmp"))

    def test_share_publish_failure_does_not_raise(self):
        with mock.patch.dict(os.environ, {"TRIM_DATA_SHARE_PATHS": os.path.join(self.tmp.name, "missing")}):
            self.assertEqual(app_main._publish_token_to_share("token", self.log), "")

    def test_share_paths_use_first_trim_path(self):
        first = os.path.join(self.tmp.name, "one")
        second = os.path.join(self.tmp.name, "two")
        with mock.patch.dict(os.environ, {"TRIM_DATA_SHARE_PATHS": first + os.pathsep + second}):
            self.assertEqual(app_main._share_dirs(), [first, second])


if __name__ == "__main__":
    unittest.main()
