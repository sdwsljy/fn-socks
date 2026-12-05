# -*- coding: utf-8 -*-
"""REST API 定义：订阅 / 节点 / SOCKS 配置 / 核心管理 / 日志。"""
import json
import os
import socket
import threading
import urllib.parse

from . import util
from .core.manager import is_binary_path_allowed
from .logger import get_logger, tail_log
from .web import HTTPError, Response


class AppContext(object):
    def __init__(self, store, subs, core, logger=None, core_log_path=None, app_log_path=None,
                 auth_token=None, service_port=None, token_path=None, share_token_path=None):
        self.store = store
        self.subs = subs
        self.core = core
        self.log = logger or get_logger(tag="api")
        self.core_log_path = core_log_path
        self.app_log_path = app_log_path
        self.auth_token = auth_token  # Web 访问令牌（None 表示未启用鉴权）
        self.service_port = service_port  # Web 管理端口，代理监听不得占用
        self.token_path = token_path  # 仅用于登录页提示路径，绝不返回 token 本身
        self.share_token_path = share_token_path  # 共享目录副本，仅用于登录页提示
        self._test_lock = threading.Lock()


def _ok(**kw):
    data = {"ok": True}
    data.update(kw)
    return data


def _port_int(value, default=1080):
    try:
        return int(value or default)
    except (TypeError, ValueError):
        return default


def _err(message, code=400):
    return Response(
        json.dumps({"ok": False, "error": message}, ensure_ascii=False),
        status=code,
    )


def resolve_active_node(store, settings, proxies, nodes, log=None):
    """解析全局当前节点；必要时自动选择第一个节点。

    返回 (node_dict_or_None, error_str_or_None)。
    - 无启用代理 -> (None, None)
    - 全部启用的代理都指定了 node_id -> (None, None)  不需要全局节点
    - 存在未指定 node_id 的代理但无全局节点 -> 自动选第一个节点
    - 完全没有节点 -> (None, "尚无节点：请先添加订阅并更新节点列表")
    """
    enabled_list = [p for p in (proxies or []) if p.get("enabled")]
    if not enabled_list:
        return None, None
    if not nodes:
        return None, "尚无节点：请先添加订阅并更新节点列表"
    active_id = settings.get("active_node_id")
    node = next((n for n in nodes if n.get("id") == active_id), None)
    if node:
        return node, None
    needs_global = any(not p.get("node_id") for p in enabled_list)
    if not needs_global:
        return None, None
    node = nodes[0]
    settings["active_node_id"] = node.get("id")
    store.save_settings(settings)
    if log:
        log.info("自动选择节点: %s" % (node.get("custom_name") or node.get("name") or node.get("id")))
    return node, None


def register_routes(app, ctx):
    # ---------------------------------------------------------------- 鉴权
    @app.route("GET", r"/api/auth/status")
    def auth_status(req):
        # 免鉴权：仅告知前端是否启用了令牌和令牌文件位置，绝不返回 token 本身
        token_path = ctx.token_path or ""
        share_path = ctx.share_token_path or ""
        return {
            "ok": True,
            "require_auth": bool(ctx.auth_token),
            "token_path": token_path,
            "token_exists": bool(token_path and os.path.isfile(token_path)),
            "share_token_path": share_path,
            "share_token_exists": bool(share_path and os.path.isfile(share_path)),
        }

    @app.route("POST", r"/api/auth/login")
    def auth_login(req):
        # 免鉴权：提交 token 进行校验，常量时间比较防时序侧信道
        import hmac
        import time
        body = req.read_json()
        token = str((body or {}).get("token") or "").strip()
        if not ctx.auth_token:
            return {"ok": True, "valid": True}  # 未启用鉴权，一律放行
        if len(token) <= 512 and token and hmac.compare_digest(token, ctx.auth_token):
            return {"ok": True, "valid": True}
        # 轻微延迟，降低在线暴力枚举速度（token 本身为高熵随机值）。
        time.sleep(0.3)
        return _err("访问令牌不正确", 401)

    # ---------------------------------------------------------------- 状态
    @app.route("GET", r"/api/status")
    def status(req):
        subs = ctx.store.load_subs()
        nodes = ctx.store.load_nodes()
        settings = ctx.store.load_settings()
        active_id = settings.get("active_node_id")
        active_node = None
        for n in nodes:
            if n.get("id") == active_id:
                active_node = n
                break
        core_status = ctx.core.status()
        proxies = settings.get("proxies") or []
        enabled_list = [p for p in proxies if p.get("enabled")]
        first = enabled_list[0] if enabled_list else (proxies[0] if proxies else {})
        return {
            "ok": True,
            "core": core_status,
            "socks": {
                "enabled": bool(enabled_list),
                "listen": first.get("listen") or "0.0.0.0",
                "port": _port_int(first.get("port")),
                "username": first.get("username") or "",
                "has_password": bool(first.get("password")),
                "udp": bool(first.get("udp")),
                "proxy_count": len(proxies),
            },
            "proxies": [{
                "id": p.get("id"),
                "enabled": bool(p.get("enabled")),
                "listen": p.get("listen") or "0.0.0.0",
                "port": _port_int(p.get("port")),
                "username": p.get("username") or "",
                "has_password": bool(p.get("password")),
                "udp": bool(p.get("udp")),
                "node_id": p.get("node_id") or "",
                "node_name": next((n.get("custom_name") or n.get("name") for n in nodes if n.get("id") == p.get("node_id")), None),
            } for p in proxies],
            "active_node": {
                "id": active_id,
                "name": (active_node.get("custom_name") or active_node.get("name")) if active_node else None,
                "type": active_node.get("type") if active_node else None,
            },
            "counts": {"subscriptions": len(subs), "nodes": len(nodes)},
        }

    # ---------------------------------------------------------------- 订阅
    @app.route("GET", r"/api/subscriptions")
    def list_subs(req):
        return _ok(subscriptions=ctx.subs.list_subs())

    @app.route("POST", r"/api/subscriptions")
    def add_sub(req):
        body = req.read_json()
        try:
            sub = ctx.subs.add_sub(
                url=str(body.get("url") or ""),
                remark=str(body.get("remark") or ""),
                user_agent=str(body.get("user_agent") or ""),
                interval_min=body.get("interval_min") or 0,
            )
        except (TypeError, ValueError) as e:
            return _err(str(e))
        return _ok(subscription=sub)

    @app.route("PUT", r"/api/subscriptions/([^/]+)")
    def update_sub(req, sub_id):
        body = req.read_json()
        fields = {}
        for k in ("remark", "user_agent", "interval_min"):
            if k in body:
                fields[k] = body[k]
        if "url" in body:
            url = str(body["url"]).strip()
            try:
                u = urllib.parse.urlsplit(url)
            except Exception:
                return _err("订阅链接格式无效")
            if (u.scheme or "").lower() not in ("http", "https"):
                return _err("订阅链接必须以 http:// 或 https:// 开头")
            if not (u.hostname or ""):
                return _err("订阅链接缺少主机名")
            fields["url"] = url
        try:
            sub = ctx.subs.update_sub_meta(sub_id, **fields)
        except (TypeError, ValueError) as e:
            return _err(str(e))
        if not sub:
            return _err("订阅不存在", 404)
        return _ok(subscription=sub)

    @app.route("DELETE", r"/api/subscriptions/([^/]+)")
    def delete_sub(req, sub_id):
        if not ctx.subs.delete_sub(sub_id):
            return _err("订阅不存在", 404)
        return _ok()

    @app.route("POST", r"/api/subscriptions/([^/]+)/update")
    def sub_update(req, sub_id):
        try:
            r = ctx.subs.update_sub(sub_id)
        except ValueError as e:
            return _err(str(e))
        return _ok(**r)

    @app.route("POST", r"/api/subscriptions/update_all")
    def sub_update_all(req):
        results = ctx.subs.update_all()
        ok_count = sum(1 for r in results if r.get("ok"))
        return _ok(updated=ok_count, total=len(results), results=results)

    # ---------------------------------------------------------------- 节点
    @app.route("GET", r"/api/nodes")
    def list_nodes(req):
        nodes = ctx.store.load_nodes()
        sub_id = req.get_param("sub_id")
        q = req.get_param("q", "").lower()
        group = req.get_param("group")
        if sub_id:
            nodes = [n for n in nodes if n.get("sub_id") == sub_id]
        if group:
            nodes = [n for n in nodes if n.get("group") == group]
        if q:
            nodes = [n for n in nodes if q in (n.get("name") or "").lower()
                     or q in (n.get("server") or "").lower()]
        return _ok(nodes=nodes)

    @app.route("POST", r"/api/nodes/import")
    def import_nodes(req):
        body = req.read_json()
        try:
            added = ctx.subs.import_links(
                str(body.get("text") or ""),
                str(body.get("group") or "手动导入"),
            )
        except ValueError as e:
            return _err(str(e))
        return _ok(added=added)

    @app.route("DELETE", r"/api/nodes/([^/]+)")
    def delete_node(req, node_id):
        removed = ctx.subs.delete_node(node_id)
        if not removed:
            return _err("节点不存在", 404)
        return _ok()

    @app.route("POST", r"/api/nodes/([^/]+)/select")
    def select_node(req, node_id):
        with ctx.store.transaction():
            nodes = ctx.store.load_nodes()
            if not any(n.get("id") == node_id for n in nodes):
                return _err("节点不存在", 404)
            settings = ctx.store.load_settings()
            settings["active_node_id"] = node_id
            ctx.store.save_settings(settings)
        return _ok()

    @app.route("PUT", r"/api/nodes/([^/]+)")
    def rename_node(req, node_id):
        """自定义节点名称；name 为空串表示恢复为订阅原始名称（移除自定义键）。"""
        body = req.read_json()
        with ctx.store.transaction():
            nodes = ctx.store.load_nodes()
            target = None
            for n in nodes:
                if n.get("id") == node_id:
                    target = n
                    break
            if not target:
                return _err("节点不存在", 404)
            if "name" in body:
                custom = str(body["name"] or "").strip()
                if len(custom) > 64:
                    return _err("节点名称过长（最多 64 字符）")
                if custom:
                    target["custom_name"] = custom
                else:
                    # 空串显式清除自定义名称，恢复订阅原始名称
                    target.pop("custom_name", None)
            ctx.store.save_nodes(nodes)
        return _ok(node={
            "id": target.get("id"),
            "name": target.get("name") or "",
            "custom_name": target.get("custom_name") or "",
            "display_name": target.get("custom_name") or target.get("name") or "",
        })

    @app.route("POST", r"/api/nodes/([^/]+)/test")
    def test_node(req, node_id):
        with ctx.store.transaction():
            nodes = ctx.store.load_nodes()
            node = next((n for n in nodes if n.get("id") == node_id), None)
            if not node:
                return _err("节点不存在", 404)
            host, port = node.get("server"), node.get("port")
        # 网络探测放在锁外，避免一个慢节点阻塞全部 API。
        latency = _tcp_ping(host, _port_int(port, 0))
        with ctx.store.transaction():
            nodes = ctx.store.load_nodes()
            target = next((n for n in nodes if n.get("id") == node_id), None)
            if target is None:
                return _err("节点不存在", 404)
            target["latency"] = latency
            ctx.store.save_nodes(nodes)
        return _ok(latency=latency)

    # ---------------------------------------------------------------- 代理配置（多条目）
    LISTEN_ALLOW = ("0.0.0.0", "127.0.0.1", "::", "::1", "localhost")

    def _proxy_out(p, nodes=None):
        out = {
            "id": p.get("id"),
            "enabled": bool(p.get("enabled")),
            "listen": p.get("listen") or "0.0.0.0",
            "port": _port_int(p.get("port")),
            "username": p.get("username") or "",
            "has_password": bool(p.get("password")),
            "udp": bool(p.get("udp")),
            "node_id": p.get("node_id") or "",
        }
        if nodes is not None:
            out["node_name"] = next(
                (n.get("custom_name") or n.get("name") for n in nodes if n.get("id") == p.get("node_id")),
                None,
            )
        return out

    def _validate_proxy(proxies, body, exclude_id=None, service_port=None):
        listen = str(body.get("listen") or "0.0.0.0")
        if listen not in LISTEN_ALLOW:
            return None, "监听地址不合法，可选 0.0.0.0 / 127.0.0.1 / :: / ::1"
        try:
            port = int(body.get("port") or 0)
        except (TypeError, ValueError):
            return None, "端口必须是数字"
        if not util.is_valid_port(port):
            return None, "端口必须在 1-65535 之间"
        if service_port and port == int(service_port):
            return None, "端口 %d 是 Web 管理端口，不能用于代理监听" % port
        for p in proxies:
            if p.get("id") == exclude_id:
                continue
            try:
                other_port = int(p.get("port") or 0)
            except (TypeError, ValueError):
                other_port = 0
            if other_port == port:
                return None, "端口 %d 已被其他代理条目占用" % port
        return (listen, port), None

    def _validate_auth(username, password):
        username = str(username or "")
        password = str(password or "")
        if bool(username) != bool(password):
            return "认证用户名和密码必须同时设置（或同时留空）"
        if len(username) > 128 or len(password) > 256:
            return "用户名或密码过长"
        return None

    def _node_id_exists(nodes, node_id):
        if not node_id:
            return True
        return any(n.get("id") == node_id for n in nodes)

    @app.route("GET", r"/api/config/proxies")
    def get_proxies(req):
        settings = ctx.store.load_settings()
        proxies = settings.get("proxies") or []
        nodes = ctx.store.load_nodes()
        return _ok(proxies=[_proxy_out(p, nodes) for p in proxies],
                   active_node_id=settings.get("active_node_id"))

    @app.route("POST", r"/api/config/proxies")
    def add_proxy(req):
        body = req.read_json()
        with ctx.store.transaction():
            settings = ctx.store.load_settings()
            proxies = settings.get("proxies") or []
            v, err = _validate_proxy(proxies, body, service_port=ctx.service_port)
            if err:
                return _err(err)
            listen, port = v
            username = str(body.get("username") or "")
            password = str(body.get("password") or "")
            err = _validate_auth(username, password)
            if err:
                return _err(err)
            node_id = body.get("node_id") or ""
            nodes = ctx.store.load_nodes()
            if not _node_id_exists(nodes, node_id):
                return _err("节点不存在", 404)
            proxy = {
                "id": "proxy-%s" % util.gen_id(),
                "enabled": bool(body.get("enabled", True)),
                "listen": listen,
                "port": port,
                "username": username,
                "password": password,
                "udp": bool(body.get("udp")),
                "node_id": node_id,
            }
            proxies.append(proxy)
            settings["proxies"] = proxies
            ctx.store.save_settings(settings)
        return _ok(proxy=_proxy_out(proxy, nodes))

    @app.route("PUT", r"/api/config/proxies/([^/]+)")
    def update_proxy(req, pid):
        body = req.read_json()
        with ctx.store.transaction():
            settings = ctx.store.load_settings()
            proxies = settings.get("proxies") or []
            target = None
            for p in proxies:
                if p.get("id") == pid:
                    target = p
                    break
            if not target:
                return _err("代理条目不存在", 404)
            # 编辑时密码框留空表示“保持原密码”，但用户名被修改时必须重新输入密码，
            # 不能把旧密码静默套到新用户名上。
            old_user = str(target.get("username") or "").strip()
            new_user = str(body.get("username", old_user) or "").strip()
            old_pass = str(target.get("password") or "")
            if "password" in body:
                new_pass = str(body.get("password") or "")
                if not new_pass and new_user == old_user and old_pass:
                    new_pass = old_pass
            else:
                new_pass = old_pass if new_user == old_user else ""
            if not new_user:
                new_pass = ""
            probe = {
                "listen": body.get("listen", target.get("listen") or "0.0.0.0"),
                "port": body.get("port", target.get("port") or 0),
            }
            v, err = _validate_proxy(proxies, probe, exclude_id=pid, service_port=ctx.service_port)
            if err:
                return _err(err)
            listen, port = v
            target["listen"] = listen
            target["port"] = port
            if "enabled" in body:
                target["enabled"] = bool(body["enabled"])
            target["username"] = new_user
            target["password"] = new_pass
            err = _validate_auth(target.get("username"), target.get("password"))
            if err:
                return _err(err)
            if "udp" in body:
                target["udp"] = bool(body["udp"])
            if "node_id" in body:
                node_id = body["node_id"] or ""
                nodes = ctx.store.load_nodes()
                if not _node_id_exists(nodes, node_id):
                    return _err("节点不存在", 404)
                target["node_id"] = node_id
            ctx.store.save_settings(settings)
            nodes = ctx.store.load_nodes()
        return _ok(proxy=_proxy_out(target, nodes))

    @app.route("DELETE", r"/api/config/proxies/([^/]+)")
    def delete_proxy(req, pid):
        with ctx.store.transaction():
            settings = ctx.store.load_settings()
            proxies = settings.get("proxies") or []
            new_list = [p for p in proxies if p.get("id") != pid]
            if len(new_list) == len(proxies):
                return _err("代理条目不存在", 404)
            settings["proxies"] = new_list
            ctx.store.save_settings(settings)
        return _ok(message="已删除")

    def _resolve_active_node(settings, proxies, nodes):
        return resolve_active_node(ctx.store, settings, proxies, nodes, ctx.log)

    @app.route("POST", r"/api/config/proxies/apply")
    def apply_proxies(req):
        with ctx.store.transaction():
            settings = ctx.store.load_settings()
            proxies = settings.get("proxies") or []
            proxy_snapshot = [dict(p) for p in proxies]
            nodes = ctx.store.load_nodes()
            settings_snapshot = dict(settings)
        # 应用阶段在锁外执行（避免阻塞服务端响应并避免长任务持锁）
        node, err = _resolve_active_node(settings_snapshot, proxy_snapshot, nodes)
        if err:
            return _err(err)
        ok, msg = ctx.core.apply(proxy_snapshot, node, nodes)
        return _ok(success=ok, message=msg)

    # 兼容旧版单条 SOCKS 接口（不再返回明文密码）
    @app.route("GET", r"/api/config/socks")
    def get_socks(req):
        settings = ctx.store.load_settings()
        proxies = settings.get("proxies") or []
        first = proxies[0] if proxies else {}
        return _ok(socks={
            "enabled": bool(first.get("enabled")),
            "listen": first.get("listen") or "0.0.0.0",
            "port": _port_int(first.get("port")),
            "username": first.get("username") or "",
            "has_password": bool(first.get("password")),
            "udp": bool(first.get("udp")),
        }, active_node_id=settings.get("active_node_id"))

    @app.route("PUT", r"/api/config/socks")
    def put_socks(req):
        body = req.read_json()
        with ctx.store.transaction():
            settings = ctx.store.load_settings()
            proxies = settings.get("proxies") or []
            if not proxies:
                proxies = [{
                    "id": "proxy-%s" % util.gen_id(),
                    "enabled": False,
                    "listen": "0.0.0.0",
                    "port": 1080,
                    "username": "",
                    "password": "",
                    "udp": False,
                }]
                settings["proxies"] = proxies
            target = proxies[0]
            if "enabled" in body:
                target["enabled"] = bool(body["enabled"])
            if "listen" in body:
                v, err = _validate_proxy(proxies, {"listen": body["listen"], "port": target.get("port")},
                                         exclude_id=target.get("id"), service_port=ctx.service_port)
                if err:
                    return _err(err)
                target["listen"] = v[0]
            if "port" in body:
                v, err = _validate_proxy(proxies, {"listen": target.get("listen"), "port": body["port"]},
                                         exclude_id=target.get("id"), service_port=ctx.service_port)
                if err:
                    return _err(err)
                target["port"] = v[1]
            if "username" in body:
                target["username"] = str(body["username"] or "")
            if "password" in body:
                target["password"] = str(body["password"] or "")
            if "username" in body and not target.get("username"):
                target["password"] = ""
            err = _validate_auth(target.get("username"), target.get("password"))
            if err:
                return _err(err)
            if "udp" in body:
                target["udp"] = bool(body["udp"])
            if "node_id" in body:
                node_id = body["node_id"] or ""
                nodes = ctx.store.load_nodes()
                if not _node_id_exists(nodes, node_id):
                    return _err("节点不存在", 404)
                settings["active_node_id"] = node_id or None
            ctx.store.save_settings(settings)
        return _ok(socks=_proxy_out(target))

    @app.route("POST", r"/api/config/socks/apply")
    def apply_socks(req):
        with ctx.store.transaction():
            settings = ctx.store.load_settings()
            proxies = settings.get("proxies") or []
            proxy_snapshot = [dict(p) for p in proxies]
            nodes = ctx.store.load_nodes()
            settings_snapshot = dict(settings)
        node, err = _resolve_active_node(settings_snapshot, proxy_snapshot, nodes)
        if err:
            return _err(err)
        ok, msg = ctx.core.apply(proxy_snapshot, node, nodes)
        return _ok(success=ok, message=msg)

    # ---------------------------------------------------------------- 核心
    @app.route("GET", r"/api/core/status")
    def core_status(req):
        return _ok(**ctx.core.status())

    @app.route("POST", r"/api/core/start")
    def core_start(req):
        ok, msg = ctx.core.start()
        return _ok(success=ok, message=msg)

    @app.route("POST", r"/api/core/stop")
    def core_stop(req):
        ok, msg = ctx.core.stop()
        return _ok(success=ok, message=msg or ("已停止" if ok else "停止失败"))

    @app.route("POST", r"/api/core/restart")
    def core_restart(req):
        ok, msg = ctx.core.restart()
        return _ok(success=ok, message=msg)

    # ---------------------------------------------------------------- 设置
    @app.route("GET", r"/api/settings")
    def get_settings(req):
        settings = ctx.store.load_settings()
        configured = settings.get("core", {}).get("binary") or ctx.core.core_binary
        # 不暴露绝对路径之外的敏感信息
        return _ok(
            core_binary=configured,
            core_binary_allowed=is_binary_path_allowed(configured, ctx.core._binary_whitelist),
            data_dir=ctx.store.data_dir,
        )

    @app.route("PUT", r"/api/settings")
    def put_settings(req):
        body = req.read_json()
        if "core_binary" in body:
            new_path = str(body["core_binary"] or "").strip()
            if new_path and not is_binary_path_allowed(new_path, ctx.core._binary_whitelist):
                return _err("核心路径不在允许目录内，已拒绝（防止任意命令执行）", 403)
            with ctx.store.transaction():
                settings = ctx.store.load_settings()
                core = settings.get("core") or {}
                core["binary"] = new_path
                settings["core"] = core
                ctx.store.save_settings(settings)
            ctx.core.set_binary(new_path)
        return _ok()

    # ---------------------------------------------------------------- 日志
    @app.route("GET", r"/api/logs")
    def get_logs(req):
        source = req.get_param("source", "core")
        try:
            lines = int(req.get_param("lines", "200") or 200)
        except ValueError:
            lines = 200
        lines = max(1, min(lines, 5000))
        if source == "app":
            path = ctx.app_log_path
        else:
            path = ctx.core_log_path
        return _ok(lines=tail_log(path, lines), source=source)


def _tcp_ping(host, port, timeout=3.0):
    """简单的 TCP 连通性测试，返回毫秒延迟；失败返回 None。"""
    if not host or not port:
        return None
    import time
    try:
        start = time.monotonic()
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        sock.close()
        elapsed = (time.monotonic() - start) * 1000
        return int(max(elapsed, 1))
    except OSError:
        return None