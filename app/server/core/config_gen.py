# -*- coding: utf-8 -*-
"""sing-box 配置生成：mixed 入站（SOCKS5/HTTP）+ 节点出站，支持每代理独立节点路由。

节点统一数据模型（node["data"]）到 sing-box outbound 的映射：
  - ss      : method / password / plugin / plugin_opts
  - ssr     : method / password / obfs / obfs_param / protocol / protocol_param
  - vmess   : uuid / security / alter_id / network / host / path / service_name / tls / sni / fp / alpn
  - vless   : uuid / flow / security / reality / pbk / sid / spx / tls / sni / fp / alpn / network / host / path / service_name
  - trojan  : password / tls / sni / fp / alpn / network / host / path / service_name / allow_insecure
  - hysteria : auth / obfs / up_mbps / down_mbps / sni / insecure / alpn
  - hysteria2 : password / sni / insecure / alpn / obfs
  - tuic    : uuid / password / congestion_control / alpn / sni / udp_relay_mode / insecure / disable_sni
  - socks   : username / password / version
  - http    : username / password / tls / sni
"""
import copy
import json


def node_to_outbound(node):
    ntype = (node.get("type") or "").lower()
    data = node.get("data") or {}
    server = node.get("server") or data.get("server") or ""
    port = node.get("port") or data.get("server_port") or 0
    if not server or not port:
        raise ValueError("节点缺少服务器地址或端口")
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("节点端口无效")

    # 从 sing-box JSON 订阅导入的节点保留原始 outbound（TLS/reality/transport 等
    # 字段无法在通用模型里无损表达）。原始配置优先，避免二次转换丢字段。
    raw = data.get("outbound")
    if isinstance(raw, dict) and raw.get("type"):
        ob = copy.deepcopy(raw)
        ob["tag"] = "proxy"
        ob.setdefault("server", server)
        ob.setdefault("server_port", port)
        return ob

    if ntype == "ss":
        ob = {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "method": data.get("method") or "aes-256-gcm",
            "password": data.get("password") or "",
        }
        plugin = data.get("plugin")
        if plugin:
            plugin_name, _, inline_opts = str(plugin).partition(";")
            ob["plugin"] = plugin_name.strip()
            ob["plugin_opts"] = data.get("plugin_opts") or inline_opts.strip()
    elif ntype == "ssr":
        ob = {
            "type": "shadowsocksr",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "method": data.get("method") or "",
            "password": data.get("password") or "",
            "obfs": data.get("obfs") or "plain",
            "obfs_param": data.get("obfs_param") or "",
            "protocol": data.get("protocol") or "origin",
            "protocol_param": data.get("protocol_param") or "",
        }
    elif ntype == "vmess":
        ob = {
            "type": "vmess",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "uuid": data.get("uuid") or "",
            "security": data.get("security") or "auto",
            "alter_id": int(data.get("alter_id") or 0),
        }
        _apply_transport(ob, data)
        _apply_tls(ob, data, tls_value=data.get("tls"))
    elif ntype == "vless":
        ob = {
            "type": "vless",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "uuid": data.get("uuid") or "",
        }
        if data.get("flow"):
            ob["flow"] = data["flow"]
        if data.get("xtls"):
            ob["flow"] = data.get("flow") or "xtls-rprx-vision"
        _apply_transport(ob, data)
        _apply_tls(ob, data, reality=data.get("reality"))
    elif ntype == "trojan":
        ob = {
            "type": "trojan",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "password": data.get("password") or "",
        }
        _apply_transport(ob, data)
        _apply_tls(ob, data, tls_value=True)
    elif ntype == "hysteria2":
        tls = {
            "enabled": True,
            "server_name": data.get("sni") or host_for_tls(data, server),
            "insecure": bool(data.get("insecure")),
        }
        if data.get("alpn"):
            tls["alpn"] = data["alpn"]
        ob = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "password": data.get("password") or "",
            "tls": tls,
        }
        if data.get("obfs"):
            ob["obfs"] = data["obfs"]
        if data.get("up_mbps"):
            ob["up_mbps"] = int(data["up_mbps"])
        if data.get("down_mbps"):
            ob["down_mbps"] = int(data["down_mbps"])
    elif ntype == "hysteria":
        tls = {
            "enabled": True,
            "server_name": data.get("sni") or host_for_tls(data, server),
            "insecure": bool(data.get("insecure")),
        }
        if data.get("alpn"):
            tls["alpn"] = data["alpn"]
        ob = {
            "type": "hysteria",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "auth_str": data.get("auth") or "",
            "tls": tls,
        }
        if data.get("obfs"):
            ob["obfs"] = data["obfs"]
        if data.get("up_mbps"):
            ob["up_mbps"] = int(data["up_mbps"])
        if data.get("down_mbps"):
            ob["down_mbps"] = int(data["down_mbps"])
    elif ntype == "tuic":
        tls = {
            "enabled": True,
            "server_name": data.get("sni") or host_for_tls(data, server),
            "insecure": bool(data.get("insecure")),
        }
        if data.get("alpn"):
            tls["alpn"] = data["alpn"]
        ob = {
            "type": "tuic",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "uuid": data.get("uuid") or "",
            "password": data.get("password") or "",
            "congestion_control": data.get("congestion_control") or "bbr",
            "tls": tls,
        }
        if data.get("udp_relay_mode"):
            ob["udp_relay_mode"] = data["udp_relay_mode"]
        if data.get("disable_sni"):
            ob["disable_sni"] = True
    elif ntype == "socks":
        ob = {
            "type": "socks",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
            "version": data.get("version") or "5",
        }
        if data.get("username") or data.get("password"):
            if not (data.get("username") and data.get("password")):
                raise ValueError("SOCKS 节点认证信息不完整（用户名和密码必须同时存在）")
            ob["username"] = data["username"]
            ob["password"] = data["password"]
    elif ntype == "http":
        ob = {
            "type": "http",
            "tag": "proxy",
            "server": server,
            "server_port": int(port),
        }
        if data.get("username") or data.get("password"):
            if not (data.get("username") and data.get("password")):
                raise ValueError("HTTP 节点认证信息不完整（用户名和密码必须同时存在）")
            ob["username"] = data["username"]
            ob["password"] = data["password"]
        _apply_tls(ob, data, tls_value=data.get("tls"))
    else:
        raise ValueError("暂不支持该节点类型: %s" % ntype)

    return ob


def host_for_tls(data, server):
    host = data.get("host")
    if isinstance(host, str) and host and not host.startswith("/"):
        return host
    return server


def _apply_transport(ob, data):
    network = (data.get("network") or "tcp").lower()
    if network in ("", "tcp"):
        return
    if network == "ws":
        ws = {}
        if data.get("path"):
            ws["path"] = data["path"]
        if data.get("host"):
            ws["headers"] = {"Host": data["host"]}
        ob["transport"] = {"type": "ws", **ws}
    elif network in ("http", "h2", "http2"):
        h2 = {}
        host = data.get("host")
        if host:
            h2["host"] = [host] if isinstance(host, str) else host
        if data.get("path"):
            h2["path"] = data["path"]
        ob["transport"] = {"type": "http", **h2}
    elif network == "httpupgrade":
        hu = {}
        if data.get("host"):
            hu["host"] = data["host"]
        if data.get("path"):
            hu["path"] = data["path"]
        ob["transport"] = {"type": "httpupgrade", **hu}
    elif network == "grpc":
        grpc = {}
        if data.get("service_name"):
            grpc["service_name"] = data["service_name"]
        ob["transport"] = {"type": "grpc", **grpc}
    elif network == "quic":
        quic = {}
        if data.get("quic_security"):
            quic["security"] = data["quic_security"]
        if data.get("quic_key"):
            quic["key"] = data["quic_key"]
        ob["transport"] = {"type": "quic", **quic}
    elif network in ("kcp", "mkcp"):
        # sing-box 不支持 mKCP，生成出来只会让整个配置校验失败。
        raise ValueError("sing-box 不支持 mKCP 传输")
    else:
        raise ValueError("sing-box 不支持该传输类型: %s" % network)


def _apply_tls(ob, data, tls_value=None, reality=False):
    tls_flag = tls_value is True or str(tls_value).lower() in ("1", "true", "tls", "reality", "xtls")
    tls_enabled = tls_flag or bool(reality) or bool(data.get("sni")) or bool(data.get("pbk"))
    if not tls_enabled:
        return
    tls = {"enabled": True}
    if data.get("sni"):
        tls["server_name"] = data["sni"]
    elif data.get("host") and isinstance(data["host"], str):
        tls["server_name"] = data["host"]
    insecure = data.get("allow_insecure") or data.get("insecure")
    if insecure:
        tls["insecure"] = True
    if data.get("alpn"):
        tls["alpn"] = data["alpn"]
    fp = data.get("fp")
    if fp and fp not in ("", "none"):
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    elif reality or data.get("pbk"):
        # sing-box 的 REALITY 客户端强制要求 uTLS，缺省用 chrome 指纹。
        tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    if reality or data.get("pbk"):
        reality_cfg = {"enabled": True}
        if data.get("pbk"):
            reality_cfg["public_key"] = data["pbk"]
        if data.get("sid"):
            reality_cfg["short_id"] = data["sid"]
        tls["reality"] = reality_cfg
    ob["tls"] = tls


def build_config(proxies_cfg, active_node, nodes=None, log_file=None):
    """生成完整 sing-box 配置（支持每条代理独立出口节点）。

    proxies_cfg 应为 list-of-dict；为兼容旧入口允许传入单 dict，
    此时若未显式声明 enabled 则默认启用，便于调用方传单条快速生成。
    重要：apply() 已对所有入口规整为 list，因此单 dict 路径不会被生产代码触及，
    此处的默认启用仅保留给历史调用/单元测试。
    """
    if isinstance(proxies_cfg, dict):
        proxies_cfg = [proxies_cfg]
        if "enabled" not in proxies_cfg[0]:
            proxies_cfg[0]["enabled"] = True
    enabled_list = [p for p in (proxies_cfg or []) if p.get("enabled")]
    nodes = nodes or []

    inbounds = []
    proxy_of_inbound = []
    used_ports = set()
    for idx, p in enumerate(enabled_list):
        username = str(p.get("username") or "")
        password = str(p.get("password") or "")
        if bool(username) != bool(password):
            raise ValueError("代理认证用户名和密码必须同时设置")
        users = []
        if username and password:
            users.append({"username": username, "password": password})
        try:
            listen_port = int(p.get("port") or 1080)
        except (TypeError, ValueError):
            raise ValueError("代理端口无效")
        if not (1 <= listen_port <= 65535):
            raise ValueError("代理端口必须在 1-65535 之间")
        if listen_port in used_ports:
            raise ValueError("代理端口重复: %d" % listen_port)
        used_ports.add(listen_port)
        inbound = {
            "type": "mixed",
            "tag": "mixed-in-%d" % idx,
            "listen": p.get("listen") or "0.0.0.0",
            "listen_port": listen_port,
        }
        if users:
            inbound["users"] = users
        inbounds.append(inbound)
        node = None
        nid = p.get("node_id")
        if nid:
            node = next((n for n in nodes if n.get("id") == nid), None)
            # 显式指定的节点已删除时必须报错。静默回退 direct 会让用户以为在走代理，
            # 实际流量却直连泄露。
            if node is None:
                raise ValueError("代理端口 %d 指定的节点不存在（可能已被删除）" % listen_port)
        else:
            node = active_node
        proxy_of_inbound.append((inbound["tag"], node))

    outbound_by_node = {}
    node_tag = {}
    outbounds = []
    for _, node in proxy_of_inbound:
        if not node:
            continue
        nid = node.get("id") or ""
        key = nid or ("obj-%d" % id(node))
        if key in outbound_by_node:
            node_tag[id(node)] = outbound_by_node[key]["tag"]
            continue
        try:
            ob = node_to_outbound(node)
        except ValueError as e:
            raise ValueError("节点「%s」生成配置失败: %s" % (
                node.get("custom_name") or node.get("name") or nid or "未命名", e))
        ob["tag"] = "node-%s" % (nid or len(outbounds))
        outbound_by_node[key] = ob
        node_tag[id(node)] = ob["tag"]
        outbounds.append(ob)
    outbounds.append({"type": "direct", "tag": "direct"})

    rules = []
    for tag, node in proxy_of_inbound:
        out_tag = node_tag.get(id(node)) if node else None
        rules.append({"inbound": [tag], "outbound": out_tag or "direct"})

    cfg = {
        "log": {"level": "info"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    }
    if log_file:
        cfg["log"]["output"] = log_file
    return cfg


def config_to_json(cfg):
    return json.dumps(cfg, ensure_ascii=False, indent=2)
