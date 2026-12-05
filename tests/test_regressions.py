# -*- coding: utf-8 -*-
"""针对本次审查修复的回归测试：订阅节点身份、传输映射、认证约束等。"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.server import parsers, storage
from app.server.core import config_gen
from app.server.parsers import helpers
from app.server.subscriptions import SubscriptionManager


def _ss_link(port, name="A", password="pw"):
    userinfo = helpers.b64encode_str("aes-256-gcm:%s" % password)
    return "ss://%s@127.0.0.1:%d#%s" % (userinfo, port, name)


def _sub_body(port, name="A", password="pw"):
    return helpers.b64encode_str(_ss_link(port, name, password))


class TestSubscriptionIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = storage.Store(self.tmp)
        self.mgr = SubscriptionManager(self.store)
        self.sub_id = self.mgr.add_sub("https://example.com/sub", remark="测试")["id"]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _update(self, body):
        with mock.patch.object(self.mgr, "fetch", return_value=(body, {})):
            return self.mgr.update_sub(self.sub_id)

    def test_refresh_preserves_node_id_and_custom_name(self):
        self._update(_sub_body(8388))
        node = self.store.load_nodes()[0]
        node["custom_name"] = "我的节点"
        self.store.save_nodes([node])
        self.store.save_settings({
            "proxies": [{"id": "p1", "enabled": True, "listen": "127.0.0.1", "port": 1080,
                         "username": "", "password": "", "node_id": node["id"]}],
            "active_node_id": node["id"],
        })

        self._update(_sub_body(8388, name="A-renamed"))
        nodes = self.store.load_nodes()
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["id"], node["id"], "同服务器/端口的节点刷新后应复用 id")
        self.assertEqual(nodes[0]["custom_name"], "我的节点", "自定义名称应保留")
        settings = self.store.load_settings()
        self.assertEqual(settings["proxies"][0]["node_id"], node["id"])

    def test_removed_node_clears_proxy_and_switches_active(self):
        self._update(_sub_body(8388))
        old = self.store.load_nodes()[0]
        self.store.save_settings({
            "proxies": [{"id": "p1", "enabled": True, "listen": "127.0.0.1", "port": 1080,
                         "username": "", "password": "", "node_id": old["id"]}],
            "active_node_id": old["id"],
        })

        self._update(_sub_body(8389, name="B"))
        new = self.store.load_nodes()[0]
        self.assertNotEqual(new["id"], old["id"])
        settings = self.store.load_settings()
        self.assertEqual(settings["proxies"][0]["node_id"], "", "引用已删除节点的代理应被清空")
        self.assertEqual(settings["active_node_id"], new["id"], "当前节点应切换到新节点")

    def test_refresh_keeps_manual_active_node(self):
        self._update(_sub_body(8388))
        sub_node = self.store.load_nodes()[0]
        manual = {"id": "manual-node", "name": "手动节点", "type": "socks",
                  "server": "127.0.0.1", "port": 1080, "data": {}}
        self.store.save_nodes(self.store.load_nodes() + [manual])
        self.store.save_settings({
            "proxies": [{"id": "p1", "enabled": True, "listen": "127.0.0.1", "port": 1080,
                         "username": "", "password": "", "node_id": sub_node["id"]}],
            "active_node_id": manual["id"],
        })

        self._update(_sub_body(8389, name="B"))
        settings = self.store.load_settings()
        self.assertEqual(settings["active_node_id"], manual["id"],
                         "刷新单个订阅不应把其他订阅/手动节点设为当前节点")
        self.assertEqual(settings["proxies"][0]["node_id"], "", "旧订阅节点删除后应清空代理引用")

    def test_delete_sub_returns_false_when_missing(self):
        self.assertTrue(self.mgr.delete_sub(self.sub_id))
        self.assertFalse(self.mgr.delete_sub(self.sub_id))

    def test_invalid_interval_rejected(self):
        with self.assertRaises(ValueError):
            self.mgr.add_sub("https://example.com/other", interval_min="abc")
        with self.assertRaises(ValueError):
            self.mgr.update_sub_meta(self.sub_id, interval_min=10081)

    def test_delete_node_clears_proxy_and_active(self):
        self._update(_sub_body(8388))
        node = self.store.load_nodes()[0]
        self.store.save_settings({
            "proxies": [{"id": "p1", "enabled": True, "listen": "127.0.0.1", "port": 1080,
                         "username": "", "password": "", "node_id": node["id"]}],
            "active_node_id": node["id"],
        })
        self.assertTrue(self.mgr.delete_node(node["id"]))
        settings = self.store.load_settings()
        self.assertEqual(settings["proxies"][0]["node_id"], "")
        self.assertIsNone(settings["active_node_id"])


class TestParserRegressions(unittest.TestCase):
    def test_ss_plugin_is_split(self):
        link = ("ss://%s@1.2.3.4:8388?plugin=v2ray-plugin%%3Btls%%3Bhost%%3Dexample.com#P"
                % helpers.b64encode_str("aes-256-gcm:pw"))
        node = parsers.links.parse_link(link)
        self.assertIsNotNone(node)
        self.assertEqual(node["data"]["plugin"], "v2ray-plugin")
        self.assertIn("tls", node["data"]["plugin_opts"])

    def test_hysteria_v1_uses_hysteria_type(self):
        node = parsers.links.parse_link("hysteria://h.example.com:443?auth=abc&up=10&down=50#V1")
        self.assertIsNotNone(node)
        self.assertEqual(node["type"], "hysteria")
        self.assertEqual(node["data"]["auth"], "abc")
        self.assertEqual(node["data"]["up_mbps"], 10)

    def test_socks_requires_username_and_password_pair(self):
        self.assertIsNone(parsers.links.parse_link("socks://onlyuser@1.2.3.4:1080#U"))
        self.assertIsNone(parsers.links.parse_link("socks://user:@1.2.3.4:1080#P"))
        node = parsers.links.parse_link("socks://user:pass@1.2.3.4:1080#A")
        self.assertIsNotNone(node)
        self.assertEqual(node["data"]["username"], "user")
        self.assertEqual(node["data"]["password"], "pass")

    def test_http_transport_not_httpupgrade(self):
        node = {"name": "h", "type": "vmess", "server": "1.2.3.4", "port": 443,
                "data": {"uuid": "u", "network": "http", "path": "/h", "host": "h.example.com", "tls": True}}
        ob = config_gen.node_to_outbound(node)
        self.assertEqual(ob["transport"]["type"], "http")
        self.assertEqual(ob["transport"]["host"], ["h.example.com"])

    def test_reality_defaults_to_chrome_utls(self):
        node = {"name": "r", "type": "vless", "server": "1.2.3.4", "port": 443,
                "data": {"uuid": "u", "reality": True, "pbk": "a" * 43}}
        ob = config_gen.node_to_outbound(node)
        self.assertEqual(ob["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})

    def test_explicit_missing_node_fails_closed(self):
        node = {"id": "n1", "name": "n", "type": "ss", "server": "1.2.3.4", "port": 8388,
                "data": {"method": "aes-256-gcm", "password": "x"}}
        with self.assertRaises(ValueError):
            config_gen.build_config(
                [{"enabled": True, "listen": "127.0.0.1", "port": 1080, "node_id": "missing"}],
                node, [node],
            )

    def test_mixed_auth_rejected(self):
        with self.assertRaises(ValueError):
            config_gen.build_config(
                {"enabled": True, "listen": "127.0.0.1", "port": 1080,
                 "username": "u", "password": ""},
                None,
            )

    def test_incomplete_socks_auth_rejected(self):
        node = {"name": "s", "type": "socks", "server": "1.2.3.4", "port": 1080,
                "data": {"username": "u", "password": ""}}
        with self.assertRaises(ValueError):
            config_gen.node_to_outbound(node)


if __name__ == "__main__":
    unittest.main()
