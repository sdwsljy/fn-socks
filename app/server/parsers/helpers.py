# -*- coding: utf-8 -*-
"""解析辅助：Base64 编解码（兼容 URL-safe / 缺失 padding）、链接切分等。"""
import base64
import binascii
import urllib.parse

try:
    from urllib.parse import unquote as _unquote
except ImportError:  # pragma: no cover
    from urllib import unquote as _unquote  # type: ignore


def b64decode_any(text):
    """解码 Base64，兼容标准 / URL-safe 字母表与缺失的 padding。

    注意：不能把 `validate=True` 直接传给 `base64.urlsafe_b64decode`——
    该包装函数只接受一个参数。这里先统一成标准字母表再交给 b64decode。
    """
    if not text:
        return None
    s = "".join(str(text).split()).rstrip("=")
    if not s or len(s) % 4 == 1:
        return None
    padded = s + "=" * ((4 - len(s) % 4) % 4)
    # 标准字母表 + URL-safe 字母表（'-'/'_' 转成 '+'/'/'）
    for variant in (padded, padded.replace("-", "+").replace("_", "/")):
        try:
            data = base64.b64decode(variant, validate=True)
        except (binascii.Error, ValueError, TypeError):
            continue
        if data:
            return data
    return None


def b64decode_str(text, encoding="utf-8"):
    data = b64decode_any(text)
    if data is None:
        return None
    try:
        return data.decode(encoding, errors="replace")
    except Exception:
        return None


def b64encode_str(text, urlsafe=False):
    data = text.encode("utf-8")
    if urlsafe:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    return base64.b64encode(data).decode("ascii").rstrip("=")


def split_link(link):
    link = link.strip()
    idx = link.find("#")
    fragment = ""
    if idx >= 0:
        fragment = link[idx + 1:]
        link = link[:idx]
    scheme = ""
    rest = link
    m = link.find("://")
    if m > 0:
        scheme = link[:m].lower()
        rest = link[m + 3:]
    return scheme, rest, _unquote(fragment)


def parse_host_port(hostport, default_port=None):
    hostport = hostport.strip()
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            return hostport, default_port
        host = hostport[1:end]
        port = default_port
        if end + 1 < len(hostport) and hostport[end + 1] == ":":
            p = hostport[end + 2:]
            try:
                port = int(p)
            except ValueError:
                port = default_port
        return host, _clamp_port(port, default_port)
    if ":" in hostport:
        host, _, p = hostport.rpartition(":")
        if host == "":
            host = hostport
        try:
            port = int(p)
        except ValueError:
            return hostport, default_port
        return host, _clamp_port(port, default_port)
    return hostport, default_port


def _clamp_port(port, default_port):
    """端口范围校验：超出 [1, 65535] 视为非法，回落到 default_port。"""
    if port is None:
        return default_port
    try:
        p = int(port)
    except (TypeError, ValueError):
        return default_port
    if 1 <= p <= 65535:
        return p
    return default_port


def qs_get(params, key, default=None):
    v = params.get(key)
    if v is None:
        return default
    if isinstance(v, list):
        v = v[0] if v else default
    return v


def qs_get_ci(params, key, default=None):
    """大小写不敏感的查询参数读取（不同客户端对 sni/SNI 等写法不一致）。"""
    if not params:
        return default
    lk = str(key).lower()
    for k, v in params.items():
        if str(k).lower() == lk:
            if isinstance(v, list):
                return v[0] if v else default
            return v
    return default


def unquote_text(text):
    """URL 解码；输入非法百分号编码时保持原样，避免解析器整体失败。"""
    if text is None:
        return None
    try:
        return _unquote(str(text))
    except (ValueError, TypeError):
        return str(text)


def split_plugin(value):
    """把 `v2ray-plugin;tls;host=x` 拆成 (插件名, 插件参数)。

    sing-box 的 shadowsocks outbound 分别使用 `plugin` 与 `plugin_opts`，
    若把整串塞进 `plugin` 会导致核心启动失败。
    """
    raw = str(value or "").strip()
    if not raw:
        return "", ""
    name, _, opts = raw.partition(";")
    return name.strip(), opts.strip()


def strip_scheme(link):
    m = link.find("://")
    if m > 0:
        return link[m + 3:]
    return link
