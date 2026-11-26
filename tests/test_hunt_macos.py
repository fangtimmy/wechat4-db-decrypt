"""macOS hunt 链路的断线诊断与 self-exec 检测测试（不依赖微信进程）。"""

import io
import pathlib
import tempfile
import unittest
from unittest import mock

from wxexport.keys import hunt


class DetachDiagnosisTest(unittest.TestCase):
    app = pathlib.Path("/tmp/wx-debug/WeChat-SIP.app")
    official = pathlib.Path("/Applications/WeChat.app/Contents/MacOS/WeChat")

    def test_official_wechat_still_running(self):
        state = {"detach_reason": "connection-terminated"}
        with mock.patch.object(hunt, "wechat_pids", return_value=[42]), \
                mock.patch.object(hunt, "process_path",
                                  return_value=self.official):
            message = hunt.describe_detach(
                state, set(), self.app, pathlib.Path("/tmp/none"))
        self.assertIn("官方微信仍在运行", message)
        self.assertIn("42", message)

    def test_empty_debug_data_dir(self):
        state = {"detach_reason": "connection-terminated"}
        with mock.patch.object(hunt, "wechat_pids", return_value=[]):
            message = hunt.describe_detach(
                state, set(), self.app, pathlib.Path("/tmp/wx-no-such-dir"))
        self.assertIn("数据目录为空或缺失", message)
        self.assertIn("--restart", message)

    def test_permission_hint_when_data_present(self):
        state = {"detach_reason": "connection-terminated"}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(hunt, "wechat_pids", return_value=[]):
            pathlib.Path(directory, "all_users").mkdir()
            message = hunt.describe_detach(
                state, set(), self.app, pathlib.Path(directory))
        self.assertIn("完全磁盘访问权限", message)

    def test_keys_already_captured(self):
        message = hunt.describe_detach(
            {"detach_reason": "connection-terminated"}, {"a" * 64},
            self.app, pathlib.Path("/tmp/none"))
        self.assertIn("候选密钥", message)


class StraySelfExecTest(unittest.TestCase):
    executable = pathlib.Path("/tmp/wx-debug/Contents/MacOS/WeChat")
    app = pathlib.Path("/tmp/wx-debug/WeChat-SIP.app")

    def test_reports_after_grace_period(self):
        state = {"stray_since": 0.0}
        log = io.StringIO()
        with mock.patch.object(hunt, "app_process_pids",
                               return_value=[100, 200]):
            self.assertIsNone(hunt.check_stray_self_exec(
                state, self.executable, 100, set(), 1000.0, log))
            self.assertIsNone(hunt.check_stray_self_exec(
                state, self.executable, 100, set(), 1005.0, log))
            message = hunt.check_stray_self_exec(
                state, self.executable, 100, set(), 1010.0, log)
        self.assertIn("self-exec", message)
        self.assertIn("200", message)
        self.assertNotIn("pid 100", message)
        self.assertIn("stray app process pids=[200]", log.getvalue())

    def test_no_stray_process(self):
        state = {"stray_since": 0.0}
        with mock.patch.object(hunt, "app_process_pids", return_value=[100]):
            self.assertIsNone(hunt.check_stray_self_exec(
                state, self.executable, 100, set(), 1000.0, io.StringIO()))
        self.assertEqual(state["stray_since"], 0.0)

    def test_keys_captured_is_not_an_error(self):
        state = {"stray_since": 990.0}
        with mock.patch.object(hunt, "app_process_pids",
                               return_value=[100, 200]):
            self.assertIsNone(hunt.check_stray_self_exec(
                state, self.executable, 100, {"a" * 64}, 1000.0,
                io.StringIO()))
        self.assertEqual(state["stray_since"], 0.0)

    def test_official_wechat_is_not_a_stray_copy(self):
        """官方微信进程名同为 WeChat，但不能算作自旋的副本进程。"""
        with mock.patch.object(hunt, "wechat_pids", return_value=[42]) as pids, \
                mock.patch.object(
                    hunt, "process_path",
                    side_effect=lambda pid: (
                        pathlib.Path("/Applications/WeChat.app/Contents/MacOS/WeChat")
                        if pid == 42 else None)):
            self.assertEqual(hunt.official_wechat_pids(self.app), [42])
        self.assertTrue(pids.called)


if __name__ == "__main__":
    unittest.main()
