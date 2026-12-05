# -*- coding: utf-8 -*-
"""Clash YAML 订阅解析：把 proxies 列表映射为统一节点模型。"""
from . import mini_yaml
from .links import make_node

_TYPE_MAP = {
    "ss": "ss",
    "ssr": "ssr",
    "vmess": "vmess",
    "vless": "vless",
    "trojan": "trojan",
    "hysteria": "hysteria",
    "hysteria2": "hysteria2",
    "tuic": "tuic",
    "socks5": "socks",
    "socks": "socks",
    "http": "http",
    "wireguard": "wireguard",
    "snell": "snell",
    "anytls": "anytls",
}


def _clash_ws_opts(p, data):
    ws = p.get("ws-opts") or {}
    if isinstance(ws, dict):
        path = ws.get("path")
        if path:
            data["path"] = str(path)
        headers = ws.get("headers")
        if isinstance(headers, dict):
            host = headers.get("Host")
            if host:
                data["host"] = str(host)
    elif ws:
        data["path"] = str(ws)


def _clash_h2_opts(p, data):
    h2 = p.get("h2-opts") or {}
    if isinstance(h2, dict):
        host = h2.get("host")
        if host:
            data["host"] = host if isinstance(host, list) else str(host)
        path = h2.get("path")
        if path:
            data["path"] = str(path)
    elif h2:
        data["host"] = str(h2)


def _clash_grpc_opts(p, data):
    g = p.get("grpc-opts") or {}
    if isinstance(g, dict):
        svc = g.get("grpc-service-name")
        if svc:
            data["service_name"] = str(svc)
    elif g:
        data["service_name"] = str(g)


def _clash_transport(p, data):
    network = str(p.get("network") or "tcp").lower()
    if network in ("h2", "http2"):
        # sing-box 的 HTTP/2 传输类型名是 http；Clash 里可能写 h2。
        network = "http"
    data["network"] = network
    if network == "ws":
        _clash_ws_opts(p, data)
    elif network == "http":
        _clash_h2_opts(p, data)
    elif network == "httpupgrade":
        # 部分 Clash 内核把 httpupgrade 参数写在 ws-opts / httpupgrade-opts。
        hu = p.get("httpupgrade-opts") or {}
        if isinstance(hu, dict):
            if hu.get("host"):
                data["host"] = str(hu["host"])
            if hu.get("path"):
                data["path"] = str(hu["path"])
        else:
            _clash_ws_opts(p, data)
    elif network == "grpc":
        _clash_grpc_opts(p, data)
    elif network in ("kcp", "mkcp"):
        kcp = p.get("kcp-opts")
        if isinstance(kcp, dict):
            header = kcp.get("header")
            if isinstance(header, dict) and header.get("type"):
                data["head_type"] = str(header["type"])
            elif kcp.get("header"):
                data["head_type"] = str(kcp["header"])
            if kcp.get("seed"):
                data["seed"] = str(kcp["seed"])

    tls_raw = p.get("tls")
    tls_on = tls_raw is True or str(tls_raw).lower() in ("1", "true", "tls", "reality", "xtls")
    reality_opts = p.get("reality-opts")
    if tls_on or isinstance(reality_opts, dict):
        data["tls"] = True
        servername = p.get("servername") or p.get("sni") or ""
        if servername:
            data["sni"] = str(servername)
        fp = p.get("client-fingerprint") or p.get("fp")
        if fp:
            data["fp"] = str(fp)
        alpn = p.get("alpn")
        if isinstance(alpn, list) and alpn:
            data["alpn"] = [str(x) for x in alpn]
        if isinstance(reality_opts, dict):
            pk = reality_opts.get("public-key")
            sid = reality_opts.get("short-id")
            if pk:
                data["reality"] = True
                data["pbk"] = str(pk)
            if sid:
                data["sid"] = str(sid)
            if reality_opts.get("fingerprint"):
                data["fp"] = str(reality_opts["fingerprint"])
        if str(tls_raw).lower() == "reality":
            data["reality"] = True
        if p.get("skip-cert-verify"):
            data["allow_insecure"] = True


def parse_clash_proxy(p):
    if not isinstance(p, dict):
        return None
    ctype = str(p.get("type") or "").lower()
    ptype = _TYPE_MAP.get(ctype)
    if ptype is None:
        return None
    server = str(p.get("server") or "")
    try:
        port = int(p.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not server or not port:
        return None
    name = str(p.get("name") or "") or ("%s:%s" % (server, port))
    data = {}

    if ptype == "ss":
        data.update({"method": str(p.get("cipher") or ""), "password": str(p.get("password") or "")})
        plugin = p.get("plugin")
        if plugin:
            plugin_name, _, inline_opts = str(plugin).partition(";")
            data["plugin"] = plugin_name.strip()
            if inline_opts.strip():
                data["plugin_opts"] = inline_opts.strip()
        opts = p.get("plugin-opts")
        if opts and isinstance(opts, dict):
            parts = []
            if opts.get("mode"):
                parts.append("mode=%s" % opts["mode"])
            if opts.get("host"):
                parts.append("host=%s" % opts["host"])
            if opts.get("path"):
                parts.append("path=%s" % opts["path"])
            if opts.get("tls"):
                parts.append("tls")
            if opts.get("mux"):
                parts.append("mux=%s" % opts["mux"])
            if parts:
                data["plugin_opts"] = ";".join(parts)
    elif ptype == "ssr":
        data.update({
            "method": str(p.get("cipher") or ""),
            "password": str(p.get("password") or ""),
            "protocol": str(p.get("protocol") or ""),
            "protocol_param": str(p.get("protocol-param") or ""),
            "obfs": str(p.get("obfs") or ""),
            "obfs_param": str(p.get("obfs-param") or ""),
        })
    elif ptype == "vmess":
        data.update({
            "uuid": str(p.get("uuid") or ""),
            "security": str(p.get("cipher") or "auto") or "auto",
            "alter_id": int(p.get("alterId") or 0),
        })
        _clash_transport(p, data)
    elif ptype == "vless":
        data["uuid"] = str(p.get("uuid") or "")
        flow = p.get("flow")
        if flow:
            data["flow"] = str(flow)
        _clash_transport(p, data)
        if str(p.get("tls", "")).lower() == "reality":
            data["reality"] = True
    elif ptype == "trojan":
        data["password"] = str(p.get("password") or "")
        _clash_transport(p, data)
    elif ptype == "hysteria":
        data["auth"] = str(p.get("auth") or p.get("password") or "")
        sni = p.get("sni") or server
        data["sni"] = str(sni)
        obfs = p.get("obfs")
        if obfs:
            data["obfs"] = str(obfs)
        for key in ("up", "down"):
            try:
                if p.get(key) is not None:
                    data["%s_mbps" % key] = int(p.get(key))
            except (TypeError, ValueError):
                pass
        if p.get("skip-cert-verify"):
            data["insecure"] = True
        alpn = p.get("alpn")
        if isinstance(alpn, list) and alpn:
            data["alpn"] = [str(x) for x in alpn]
    elif ptype == "hysteria2":
        data["password"] = str(p.get("password") or "")
        sni = p.get("sni") or server
        data["sni"] = str(sni)
        if p.get("skip-cert-verify"):
            data["insecure"] = True
        alpn = p.get("alpn")
        if isinstance(alpn, list) and alpn:
            data["alpn"] = [str(x) for x in alpn]
        obfs = p.get("obfs")
        if obfs:
            data["obfs"] = {"type": str(obfs)}
            pwd = p.get("obfs-password") or p.get("obfs_password")
            if pwd:
                data["obfs"]["password"] = str(pwd)
    elif ptype == "tuic":
        data.update({
            "uuid": str(p.get("uuid") or ""),
            "password": str(p.get("password") or ""),
        })
        cc = p.get("congestion-controller")
        if cc:
            data["congestion_control"] = str(cc)
        sni = p.get("sni")
        if sni:
            data["sni"] = str(sni)
        alpn = p.get("alpn")
        if isinstance(alpn, list) and alpn:
            data["alpn"] = [str(x) for x in alpn]
        if p.get("skip-cert-verify"):
            data["insecure"] = True
        if p.get("disable-sni"):
            data["disable_sni"] = True
    elif ptype == "socks":
        data["version"] = "5"
        if p.get("username"):
            data["username"] = str(p.get("username"))
        if p.get("password"):
            data["password"] = str(p.get("password"))
    elif ptype == "http":
        data["version"] = "1.1"
        if p.get("username"):
            data["username"] = str(p.get("username"))
        if p.get("password"):
            data["password"] = str(p.get("password"))
    elif ptype in ("wireguard", "snell", "anytls"):
        data["unsupported"] = True
        data["extra"] = dict(p)

    node = make_node(ptype, name, server, port, data)
    return node


def parse_clash(text):
    proxies = mini_yaml.extract_proxies(text)
    if proxies is None:
        return None
    nodes = []
    for p in proxies:
        try:
            node = parse_clash_proxy(p)
        except (TypeError, ValueError, KeyError):
            node = None
        if node:
            nodes.append(node)
    return nodes
