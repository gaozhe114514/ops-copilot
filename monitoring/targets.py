# -*- coding: utf-8 -*-
"""监测目标安全校验：只允许用户明确配置的 http/https 健康检查地址。

安全边界（不提供网段扫描、不自动发现主机、不跟随重定向、不发送凭据）：
1. 只接受 http / https，拒绝 URL 内嵌用户名口令、拒绝非法端口与超长地址；
2. 解析域名得到全部 IP，任一 IP 属于环回 / 私网 / 保留 / 组播 / 链路本地地址时默认拒绝；
3. 本地与内网目标必须由管理员通过环境变量显式放行：
   - `OPS_MONITOR_ALLOW_PRIVATE=1` 允许环回与私网（仍永远禁止链路本地 169.254.0.0/16 等元数据地址）；
   - `OPS_MONITOR_ALLOWED_HOSTS=host1,10.0.0.0/24,127.0.0.1` 精确放行主机名 / IP / CIDR。
4. 真正的请求阶段仍使用 follow_redirects=False、trust_env=False，且只记录状态码、耗时与错误分类，
   不保存响应内容与任何凭据。
"""
import ipaddress
import os
import socket
from typing import Any, Dict, List
from urllib.parse import urlsplit, urlunsplit


class TargetBlocked(ValueError):
    """目标地址被安全策略拒绝。"""

    code = "blocked"


class TargetInvalid(ValueError):
    """目标地址格式非法。"""

    code = "invalid"


def _env_truthy(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _allowed_entries() -> List[str]:
    raw = os.environ.get("OPS_MONITOR_ALLOWED_HOSTS") or ""
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


def _host_explicitly_allowed(host: str, ip: ipaddress._BaseAddress) -> bool:
    if _env_truthy("OPS_MONITOR_ALLOW_PRIVATE"):
        return True
    for entry in _allowed_entries():
        if entry == host or entry == str(ip):
            return True
        if "/" in entry:
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ip.version == net.version and ip in net:
                    return True
            except ValueError:
                continue
    return False


def _classify_ips(host: str, ips: List[ipaddress._BaseAddress]) -> None:
    for ip in ips:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise TargetBlocked(f"目标解析到受限地址（{ip}），监测功能禁止访问链路本地、组播或保留地址段")
        if ip.is_loopback or ip.is_private:
            if not _host_explicitly_allowed(host, ip):
                raise TargetBlocked(
                    "目标属于本地或内网地址；如需监测本机或内网服务，请由管理员设置环境变量 "
                    "OPS_MONITOR_ALLOW_PRIVATE=1 或在 OPS_MONITOR_ALLOWED_HOSTS 中明确放行该主机"
                )


def validate_target(url: str, *, resolve: bool = True) -> Dict[str, Any]:
    """校验并归一化监测 URL；非法抛 TargetInvalid，被策略拒绝抛 TargetBlocked。"""
    raw = (url or "").strip()
    if not raw or len(raw) > 500:
        raise TargetInvalid("健康检查地址不能为空且不超过 500 个字符")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise TargetInvalid("健康检查地址不能包含空白或控制字符")
    try:
        parts = urlsplit(raw)
    except ValueError as e:
        raise TargetInvalid(f"健康检查地址无法解析：{e}")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise TargetInvalid("只支持 http:// 或 https:// 健康检查地址")
    if parts.username is not None or parts.password is not None:
        raise TargetInvalid("健康检查地址不允许内嵌用户名或口令")
    host = (parts.hostname or "").strip()
    if not host:
        raise TargetInvalid("健康检查地址缺少主机名")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        raise TargetInvalid("健康检查地址端口非法")
    if not 1 <= port <= 65535:
        raise TargetInvalid("健康检查地址端口非法")
    try:
        literal = ipaddress.ip_address(host)
        ips = [literal]
    except ValueError:
        if resolve:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except socket.gaierror:
                raise TargetInvalid(f"域名无法解析：{host}")
            seen = []
            for info in infos:
                addr = info[4][0]
                try:
                    ip = ipaddress.ip_address(addr.split("%")[0])
                except ValueError:
                    continue
                if ip not in seen:
                    seen.append(ip)
            if not seen:
                raise TargetInvalid(f"域名未解析到可用地址：{host}")
            ips = seen
        else:
            ips = []
    if ips:
        _classify_ips(host.lower(), ips)

    netloc = parts.netloc
    # 去掉可能存在的默认端口以外的空 authority 问题；保留用户原始 host:port 写法
    normalized = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return {
        "url": normalized,
        "host": host,
        "port": port,
        "scheme": scheme,
        "resolved_ips": [str(i) for i in ips],
    }


def is_private_target_allowed() -> bool:
    return _env_truthy("OPS_MONITOR_ALLOW_PRIVATE") or bool(_allowed_entries())
