# -*- coding: utf-8 -*-
"""fn-socks — 后端入口。

用法:
  python main.py [--host 0.0.0.0] [--port 8080] [--data-dir ./data]
                 [--www-dir ../www] [--core-path sing-box]
                 [--auth-token TOKEN | --auth-token-file FILE]
                 [--no-auto-token] [--unix-socket PATH]
"""
import argparse
import os
import secrets
import signal
import sys
import time

# 支持以脚本方式直接运行（python main.py），等价于包内运行
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    __package__ = "server"

from . import api as api_mod
from . import util
from .core.manager import CoreManager
from .logger import get_logger
from .storage import Store
from .subscriptions import SubscriptionManager
from .web import App, Server

DEFAULT_PORT = 8080
TOKEN_FILE = "auth_token"  # 私有权威令牌，沿用无扩展名以兼容旧版本
SHARE_TOKEN_FILE = "auth_token.txt"  # 共享目录副本，使用 .txt 便于 NAS 文件管理器直接打开


def _resolve_auth_token(args, data_dir, logger):
    """决定本次使用的 auth_token：

    优先级：--auth-token > --auth-token-file > data_dir/auth_token > 自动生成并持久化。
    --no-auto-token 仅在显式设置 FN_SOCKS_ALLOW_NO_AUTH=1 时生效（仅本地 dev）。
    """
    if args.no_auto_token:
        # 仅允许在明确设置环境变量的本地开发场景关闭鉴权，避免误把生产服务裸奔。
        if os.environ.get("FN_SOCKS_ALLOW_NO_AUTH", "").lower() in ("1", "true", "yes"):
            logger.warn("已通过 --no-auto-token 禁用 Web 鉴权（FN_SOCKS_ALLOW_NO_AUTH=1），仅限本地开发")
            return None
        logger.error("拒绝 --no-auto-token：如需本地无鉴权调试，请设置 FN_SOCKS_ALLOW_NO_AUTH=1")
    if args.auth_token:
        return args.auth_token
    if args.auth_token_file:
        try:
            with open(args.auth_token_file, "r", encoding="utf-8") as f:
                t = f.read().strip()
            if t:
                return t
        except OSError as e:
            logger.warn("读取 --auth-token-file 失败: %s" % e)
    token_path = os.path.join(data_dir, TOKEN_FILE)
    try:
        if os.path.isfile(token_path):
            with open(token_path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if existing:
                try:
                    os.chmod(token_path, 0o600)
                except OSError:
                    pass
                logger.info("访问令牌文件: %s" % token_path)
                return existing
    except OSError as e:
        # 常见于旧 root 版本遗留的 root:root 0600 文件。目录归包用户时可以直接重建。
        logger.warn("读取访问令牌文件失败: %s (%s)，将尝试重建" % (token_path, e))

    # 自动生成并以原子替换方式持久化。旧文件不可读/为空时先删除，避免 O_TRUNC 失败。
    new_token = secrets.token_urlsafe(24)
    tmp_path = token_path + ".tmp"
    try:
        try:
            if os.path.exists(token_path):
                os.unlink(token_path)
        except OSError:
            pass
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_token)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, token_path)
    except OSError as e:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise RuntimeError(
            "无法创建访问令牌文件 %s: %s。请确认应用数据目录归包用户所有且可写。" % (token_path, e)
        )
    logger.warn("首次启动：已自动生成访问令牌并写入 %s" % token_path)
    logger.warn("API 调用需在请求头携带：Authorization: Bearer <token>")
    return new_token


def _share_dirs():
    """返回应用声明共享目录的候选路径，优先使用 fnOS 注入的 TRIM_DATA_SHARE_PATHS。"""
    raw = os.environ.get("TRIM_DATA_SHARE_PATHS", "")
    dirs = [p.strip() for p in raw.split(os.pathsep) if p.strip()]
    if dirs:
        return dirs
    appdest = os.environ.get("TRIM_APPDEST", "")
    if appdest:
        parent = os.path.dirname(appdest)
        for leaf in ("share/fn-socks", "shares/fn-socks", "share", "shares"):
            path = os.path.join(parent, leaf)
            if os.path.isdir(path):
                dirs.append(path)
                break
    return dirs


def _publish_token_to_share(token, logger):
    """把登录令牌副本写到用户可见共享目录，方便不熟悉应用私有目录的用户查找。

    权威令牌仍在 data_dir/auth_token；共享目录只放 auth_token.txt 副本。
    只有应用包用户和 root 可读，避免同一共享目录的其他用户拿到管理权限。
    写入失败不影响登录。
    """
    if not token:
        return ""
    dirs = _share_dirs()
    if not dirs:
        logger.info("未找到数据共享目录，跳过登录令牌副本")
        return ""
    target = os.path.join(dirs[0], SHARE_TOKEN_FILE)
    legacy = os.path.join(dirs[0], TOKEN_FILE)
    tmp_path = target + ".tmp"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(token)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        # 1.1.4 及更早版本在共享目录写的是无扩展名的 auth_token。
        # 升级后清理旧副本，避免用户误打开旧文件或误以为令牌未更新。
        if legacy != target and os.path.isfile(legacy):
            try:
                os.unlink(legacy)
            except OSError:
                pass
    except OSError as e:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        logger.warn("写入共享目录令牌副本失败: %s (%s)" % (target, e))
        return ""
    note_path = os.path.join(dirs[0], "登录令牌说明.txt")
    if not os.path.exists(note_path):
        try:
            with open(note_path, "w", encoding="utf-8") as f:
                f.write(
                    "本目录的 auth_token.txt 是 fn-socks 登录令牌。\n"
                    "拥有该文件等同于拥有 fn-socks 管理后台登录权限，请勿转发或公开分享。\n"
                    "令牌也可在 SSH 中执行 sudo /var/apps/fn-socks/cmd/main token 查看。\n"
                )
            os.chmod(note_path, 0o644)
        except OSError as e:
            logger.warn("写入共享目录说明失败: %s (%s)" % (note_path, e))
    logger.warn("共享目录登录令牌副本: %s（包含管理后台凭据，请限制共享权限）" % target)
    return target


def auto_start_core(store, core, logger):
    """核心自启动：后端启动时自动恢复代理核心。

    读取设置中的代理配置，若存在启用的代理条目且有可用节点，
    则自动生成配置并启动 sing-box 核心（等价于用户在页面上点击「应用」）。
    失败仅记录日志，不阻断后端启动。
    """
    try:
        settings = store.load_settings()
        proxies = settings.get("proxies") or []
        enabled = [p for p in proxies if p.get("enabled")]
        if not enabled:
            logger.info("核心自启动: 无启用的代理配置，跳过")
            return
        nodes = store.load_nodes()
        node, err = api_mod.resolve_active_node(store, settings, proxies, nodes, logger)
        if err:
            logger.warn("核心自启动跳过: %s" % err)
            return
        ok, msg = core.apply(proxies, node, nodes)
        if ok:
            logger.info("核心自启动: %s" % msg)
        else:
            logger.error("核心自启动失败: %s" % msg)
    except Exception as e:
        logger.error("核心自启动异常: %s" % e)


def build_parser():
    p = argparse.ArgumentParser(description="fn-socks backend")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--data-dir", default="data")
    p.add_argument("--www-dir", default=None)
    p.add_argument("--core-path", default="")
    p.add_argument("--auth-token", default="",
                   help="显式指定 Web 访问令牌；优先级最高")
    p.add_argument("--auth-token-file", default="",
                   help="从文件读取 Web 访问令牌")
    p.add_argument("--no-auto-token", action="store_true",
                   help="禁用 Web 鉴权（仅 dev 用，存在严重安全风险）")
    p.add_argument("--unix-socket", default="")
    p.add_argument("--log-level", default="info")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    data_dir = os.path.abspath(args.data_dir)
    util.ensure_dir(data_dir)
    try:
        os.chmod(data_dir, 0o700)  # 数据目录含令牌、订阅链接和节点凭据
    except OSError:
        pass

    app_log = os.path.join(data_dir, "logs", "app.log")
    core_log = os.path.join(data_dir, "logs", "core.log")
    logger = get_logger(app_log, args.log_level, "app")
    logger.info("===== fn-socks 后端启动 =====")
    logger.info("数据目录: %s" % data_dir)

    store = Store(data_dir)
    subs = SubscriptionManager(store, logger)
    core = CoreManager(os.path.join(data_dir, "core"), core_binary=args.core_path, logger=logger)

    # 从设置读取核心路径（优先于启动参数；启动参数必须是白名单内）
    settings = store.load_settings()
    saved_binary = settings.get("core", {}).get("binary")
    if saved_binary:
        core.set_binary(saved_binary)

    try:
        auth_token = _resolve_auth_token(args, data_dir, logger)
    except RuntimeError as e:
        logger.error(str(e))
        return 1
    share_token_path = _publish_token_to_share(auth_token, logger)

    ctx = api_mod.AppContext(
        store=store,
        subs=subs,
        core=core,
        logger=logger,
        core_log_path=core_log,
        app_log_path=app_log,
        auth_token=auth_token,
        service_port=args.port,
        token_path=os.path.join(data_dir, TOKEN_FILE),
        share_token_path=share_token_path or None,
    )

    app = App(auth_token=auth_token, logger=logger)
    if args.www_dir and os.path.isdir(args.www_dir):
        app.serve_static(os.path.abspath(args.www_dir), "/")
        logger.info("静态目录: %s" % os.path.abspath(args.www_dir))
    api_mod.register_routes(app, ctx)

    server = Server(
        app,
        host=args.host,
        port=args.port,
        unix_socket=args.unix_socket or None,
        logger=logger,
    )
    server.start()
    logger.info("监听: %s:%d" % (args.host, args.port))

    # 订阅自动更新调度（按 sub.interval_min 触发）
    subs.start_auto_updater()

    # 核心自启动：后端启动时自动恢复代理核心（有启用代理且存在节点时）
    auto_start_core(store, core, logger)

    stop_flag = [False]

    def _on_signal(signum, frame):
        stop_flag[0] = True

    try:
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    except (ValueError, OSError):
        pass

    try:
        while not stop_flag[0]:
            time.sleep(0.5)
    finally:
        logger.info("收到退出信号，正在停止代理核心并关闭服务...")
        subs.stop_auto_updater()
        core.stop(wait=True)
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())