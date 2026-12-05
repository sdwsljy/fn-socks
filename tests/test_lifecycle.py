# -*- coding: utf-8 -*-
"""生命周期脚本回归测试：启动失败必须清理进程与 PID，停止必须复核进程身份。"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "cmd", "main")


def _script():
    with open(MAIN, "r", encoding="utf-8") as f:
        return f.read()


def _function(text, name):
    m = re.search(r"^%s\(\) \{$" % re.escape(name), text, re.M)
    if not m:
        raise AssertionError("缺少函数: %s" % name)
    start = m.start()
    end = text.find("\n}\n", start)
    if end < 0:
        raise AssertionError("函数未闭合: %s" % name)
    return text[start:end + 3]


class TestLifecycleScript(unittest.TestCase):
    def test_start_failure_cleans_spawned_process(self):
        start = _function(_script(), "start")
        self.assertIn('kill_verified "$PID" "$SERVER_DIR/main.py" 10', start)
        self.assertIn("stop || true", start)
        # 健康探测失败时不能只打印错误，必须删除 PID 文件
        tail = start[start.index("服务启动失败"):]
        self.assertIn('rm -f "$PID_FILE"', tail)

    def test_stop_is_verified_and_reports_failure(self):
        stop = _function(_script(), "stop")
        self.assertIn('kill_verified "$PID" "$SERVER_DIR/main.py" 10', stop)
        self.assertIn('kill_verified "$SB_PID"', stop)
        self.assertIn("return 1", stop)
        self.assertNotIn("exit 0", stop)

    def test_kill_verified_rechecks_before_sigkill(self):
        body = _function(_script(), "kill_verified")
        first = body.index("kill -9")
        after = body[first:]
        self.assertIn("pid_matches", after,
                      "SIGKILL 前必须再次确认 cmdline，避免 pid 复用误杀")

    def test_case_propagates_stop_exit_code(self):
        self.assertIn("stop) stop; exit $?", _script())

    def test_health_probe_has_python_fallback(self):
        body = _function(_script(), "probe_http")
        self.assertIn("urllib.request", body)
        self.assertIn("/api/status", body)


if __name__ == "__main__":
    unittest.main()
