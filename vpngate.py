#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测流水线（模板仓库）。

流程:
  1. 抓取 VPN Gate 原始节点（官方 API；请求失败或筛不出候选节点时回退 GitHub 镜像）
  2. 只保留带 TCP 入口的 SSTP 节点（端口从 OpenVPN 配置推断，需由 Worker 验证）
  3. 去重 → 按 Ping 预排序 →（可选）截断
  4. 并发调用检测 Worker
  5. 合并静态优选域名与优选 API 端点
  6. 生成 public/data.json + public/index.html + public/nodes.txt

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import gate_staging
import argparse
import base64
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import sys
import tempfile
import shutil
import time
import uuid
import sqlite3
import unicodedata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, NoReturn
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import ReadTimeoutError
from urllib3.util.retry import Retry

from gate_budget import Budget, BudgetError, GitStore, LocalStore, ReservedSession
from gate_budget_guard import configured_budget
from gate_exit_evidence import enrich_native, load_catalog
from gate_history import load_history, record_history, stability_score
from gate_monitor import save_run_metrics
from gate_observations import ObservationJournal, JournalError
from gate_planner import plan, scope_for
from gate_publish_guard import inspect_proposal, parse_policy
import gate_member_shadow
import gate_output_journal
import gate_output_binding
import gate_route_quality

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 1


def build_info():
    sha = os.getenv("GITHUB_SHA", "")
    run = os.getenv("GITHUB_RUN_ID", "")
    return {
        "version": "2.0.0-full-request-control-rc1",
        "commit": sha[:12] if re.fullmatch("[0-9a-f]{40}", sha) else "",
        "run_id": run if re.fullmatch("[0-9]{1,20}", run) else "",
    }



DEFAULT_REQUEST_BUDGET = 200
DEFAULT_MAX_PUBLISH_TOTAL = 30
MAX_CONCURRENCY = 32
CONNECT_TIMEOUT = 8.0
MAX_CONFIG_B64_LENGTH = 128 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_CHECK_RESPONSE_BYTES = 256 * 1024
MAX_ENTRY_RESPONSE_BYTES = 512 * 1024
STOP_FAILURE_CODES = frozenset({"rate_limit", "access_denied", "redirect", "invalid_response", "response_too_large", "resource_limit", "service_circuit", "node_failure_circuit"})
PROBE_CONCURRENCY = 4
SERVICE_FAILURE_THRESHOLD = 8
NODE_FAILURE_THRESHOLD = 32
NODE_FAILURE_CODES = frozenset({"reported_timeout", "reported_handshake", "timeout", "tls", "connection"})
FAILURE_LABELS = {
    "node_failure_circuit": "连续多节点超时或握手失败，保护性停止（非 Worker 故障结论）",
    "resource_limit": "Cloudflare 1102 资源超限（CPU 或内存）",
    "service_circuit": "持续 HTTP 502/503/504 服务异常，停止送检",
    "rate_limit": "HTTP 429 限流",
    "access_denied": "HTTP 401/403 访问受限",
    "redirect": "HTTP 重定向",
    "invalid_response": "检测接口响应格式异常",
    "response_too_large": "检测接口响应超过大小限制",
    "timeout": "检测请求超时",
    "tls": "TLS 握手或证书错误",
    "connection": "连接失败",
    "http_error": "其他 HTTP 错误",
    "worker_error": "检测服务异常",
    "check_failed": "检测未成功",
    "reported_timeout": "检测服务报告超时",
    "reported_handshake": "检测服务报告握手失败",
    "deadline": "整轮超时",
    "aborted": "保护性停止，未送检",
    "submission": "任务提交失败",
    "unknown": "未知",
}

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_OPTIMAL_API = "https://cf.090227.xyz/cmcc?ips=8"

# 占位符检测只针对完整主机名和保留示例域名。
PLACEHOLDER_HOSTS = {"你的域名", "yourdomain", "your_github_username.github.io"}
GROUP_BY_CHOICES = ("registered", "exit")

# 静态优选域名池（可用 EDGE_HOSTS 整体覆盖）
DEFAULT_EDGE_HOSTS = [
    "cookiebot.com:443",
    "shopify.com:443",
    "www.speedtest.net:443",
    "saas.sin.fan:443",
    "www.mfyx.cn:443",
    "cf.nyanya.moe:443",
    "cf.877774.xyz:443",
    "cdn.204910.best:443",
    "cdn.ctn32.us.kg:443",
    "p.etime.vip:443",
    "cmcc.vvvv.ee:443",
    "cfsaas.080112.xyz:443",
    "cdn.aneko.ink:443",
    "hk.cf.3666888.xyz:443",
    "best.hzample.kdns.fr:443",
    "ctsg.cfyx.aliyun.20237737.xyz:443",
    "china-unicom.cname.cloudflare.468123.xyz:443",
]

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> NoReturn:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0, maximum: int | None = None) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} 不能大于 {maximum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if not math.isfinite(value) or value < minimum:
        raise ConfigError(f"{name} 必须是大于等于 {minimum} 的有限数值")
    if name in {"MIN_SUCCESS_RATIO", "MAX_WORKER_ERROR_RATIO"} and value > 1:
        raise ConfigError(f"{name} 必须在 0 到 1 之间")
    return value


def _is_placeholder(value: str) -> bool:
    """判断检测地址是不是模板里的占位符；按主机名判断，避免误伤 myexample.com 这类真实域名。"""
    try:
        host = urlsplit(value if "://" in value else "//" + value).hostname or ""
    except ValueError:
        return False
    host = host.lower().rstrip(".")
    return host in PLACEHOLDER_HOSTS or host == "example.com" or host.endswith(".example.com")


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    # 兼容 Secret 误填成 https://host 导致拼出 https://https://host 的情况
    while re.match(r"^https?://https?://", value, re.I):
        value = value.split("://", 1)[1]
    if _is_placeholder(value):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ConfigError("无法解析检测 Worker 地址") from None
    if (
        parts.scheme not in ("http", "https")
        or not host
        or parts.username is not None
        or parts.fragment
        or (port is not None and port == 0)
        or not normalize_endpoint(f"[{host}]" if ":" in host else host)
    ):
        raise ConfigError("检测 Worker 地址的协议、主机或端口无效")

    path = parts.path.rstrip("/")
    if path.lower().split("/")[-1] in {"admin", "sub", "nodes.txt"}:
        raise ConfigError("DOMAIN 应填写检测服务地址；当前路径属于管理、订阅或节点列表。")
    if not path.endswith("/check"):
        path = path + "/check"

    params = [item for item in parts.query.split("&") if item]
    sstp_params = [item for item in params if item.startswith("sstp=")]
    if len(sstp_params) > 1:
        raise ConfigError("检测 Worker 地址包含多个 sstp 参数")
    credentials = sstp_params[0][len("sstp="):] if sstp_params else ""
    if "@" in credentials and not credentials.endswith("@"):
        raise ConfigError("检测 Worker 地址须为待填入节点地址的前缀")
    if "@" not in credentials:
        credentials = (credentials or "vpn:vpn") + "@"
    query = "&".join([item for item in params if not item.startswith("sstp=")] + ["sstp=" + credentials])
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_edgetunnel_base(raw: str) -> str:
    """Native admin API: HTTPS only, exact route, fixed VPN Gate credentials."""
    base = normalize_worker_base(raw)
    parts = urlsplit(base)
    if parts.scheme != "https" or parts.path not in ("/check", "/admin/check") or parts.query != "sstp=vpn:vpn@":
        raise ConfigError("edgetunnel 模式仅接受 HTTPS 主机或 /admin/check 检测地址，不接受额外参数")
    return f"https://{parts.netloc}/admin/check?sstp=vpn:vpn@"


def _is_ipv6(text: str) -> bool:
    if "%" in text:
        return False
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def normalize_hostname(host: str) -> str | None:
    """Validate a bare DNS hostname or IPv4 address without stripping arbitrary suffixes."""
    if not isinstance(host, str) or not 0 < len(host) <= 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in host.split(".")
    ):
        return None
    if "." in host and all(part.isdecimal() for part in host.split(".")):
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            return None
    return host.lower()


def clean_text(value: Any, limit: int = 160) -> str:
    """Keep bounded, single-line display text; discard structured or control-character input."""
    if not isinstance(value, str):
        return ""
    text = "".join(" " if unicodedata.category(char) in {"Cc", "Cf", "Cs"} else char for char in value[:limit * 4])
    return " ".join(text.split())[:limit]


def country_code(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    return text.upper() if re.fullmatch(r"[A-Za-z]{2}", text) else ""


def valid_ip(value: Any) -> str | None:
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def nonnegative_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 2**63 - 1 else None
    text = value.strip()
    if not re.fullmatch(r"[0-9]{1,19}", text):
        return None
    number = int(text)
    return number if number <= 2**63 - 1 else None


def request_timeout(read_timeout: float) -> tuple[float, float]:
    """Bound connection setup independently from the response read timeout."""
    return min(CONNECT_TIMEOUT, read_timeout), read_timeout


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
        if not _is_ipv6(host):
            return None
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            if not _is_ipv6(text):
                return None
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{ipaddress.IPv6Address(host)}]:{port_number}"
    normalized = normalize_hostname(host)
    return f"{normalized}:{port_number}" if normalized else None


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    rejected = 0
    for item in raw.split(","):
        if not item.strip():
            continue
        endpoint = normalize_endpoint(item)
        if endpoint is None:
            rejected += 1
        elif endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    if rejected:
        log("EDGE POOL", f"配置入口中已丢弃 {rejected} 个格式无效的地址")
    return endpoints


def parse_runtime_quarantine(raw: str) -> frozenset[tuple[str, int]]:
    """Explicit operator incident quarantine, exact endpoints only; no network I/O."""
    if not raw.strip():
        return frozenset()
    if len(raw) > 16384:
        raise ConfigError("GATE_RUNTIME_QUARANTINE too large")
    entries = raw.split(",")
    if len(entries) > 100:
        raise ConfigError("GATE_RUNTIME_QUARANTINE supports at most 100 endpoints")
    result = set()
    for entry in entries:
        match = re.fullmatch(r"([A-Za-z0-9.-]+):(\d{1,5})", entry.strip())
        if not match:
            raise ConfigError("GATE_RUNTIME_QUARANTINE requires exact hostname:port entries")
        host, port = normalize_hostname(match[1]), int(match[2])
        if not host or not 1 <= port <= 65535:
            raise ConfigError("GATE_RUNTIME_QUARANTINE contains invalid endpoint")
        result.add((host, port))
    return frozenset(result)


def runtime_quarantined(host: str, port: int, cfg: "Config") -> bool:
    return (str(host).lower(), port) in cfg.runtime_quarantine


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            if name.lower() == f"{owner.lower()}.github.io":
                return f"https://{owner}.github.io/nodes.txt"
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    group_by: str = "registered"
    max_unknown_per_country: int = 0
    max_publish_total: int = DEFAULT_MAX_PUBLISH_TOTAL
    edge_priority: str = "static"
    probe_443: bool = True
    history_file: str = ""
    request_budget: int = DEFAULT_REQUEST_BUDGET
    max_worker_error_ratio: float = 0.5
    check_backend: str = "legacy"
    probe_epoch: int = 0
    incremental: bool = False
    pace_minutes: int = 60
    split_pace: bool = False
    runtime_quarantine: frozenset[tuple[str, int]] = frozenset()
    require_route_evidence: bool = False
    qualified_routes: tuple[gate_route_quality.Route, ...] = ()
    route_publish_limit: int = 5
    stable_route_identity: bool = False
    require_native_control: bool = False

    @property
    def effective_request_limit(self) -> int:
        """Apply the absolute per-run request budget even if MAX_CHECK_NODES is zero."""
        remaining = max(0, self.request_budget - int(self.check_backend == "edgetunnel"))
        return min(self.max_check_nodes or remaining, remaining)

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            domain = os.environ.get("DOMAIN", "").strip()
            if domain:
                raw_worker = domain
        backend = os.environ.get("CHECK_BACKEND", "legacy").strip().lower()
        if backend not in ("legacy", "edgetunnel"):
            raise ConfigError("CHECK_BACKEND 只能是 legacy 或 edgetunnel")
        if backend == "edgetunnel":
            worker_base = normalize_edgetunnel_base(raw_worker)
            if not os.environ.get("EDGETUNNEL_PASSWORD", "").strip():
                raise ConfigError("edgetunnel 模式需要 Secret EDGETUNNEL_PASSWORD")
        else:
            worker_base = normalize_worker_base(raw_worker)
            if urlsplit(worker_base).path == "/admin/check":
                raise ConfigError("/admin/check 需要 CHECK_BACKEND=edgetunnel")

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        strict = os.environ.get("GATE_REQUIRE_ROUTE_EVIDENCE", "false").strip().lower()
        if strict not in ("true", "false"):
            raise ConfigError("GATE_REQUIRE_ROUTE_EVIDENCE must be true or false")
        stable = os.environ.get("GATE_STABLE_ROUTE_ID", "false").strip().lower()
        paired = os.environ.get("GATE_REQUIRE_NATIVE_CONTROL", "false").strip().lower()
        if stable not in ("true", "false") or paired not in ("true", "false"):
            raise ConfigError("invalid stable identity or native control setting")
        if paired == "true" and (strict != "true" or stable != "true"):
            raise ConfigError("native control requires strict evidence and stable identity")
        routes = ()
        if strict == "true":
            if not static_raw or not edge_hosts:
                raise ConfigError("strict mode requires explicit operator-approved HOSTS_ENTRY")
            try:
                routes = gate_route_quality.eligible_routes(
                    os.environ.get("GATE_RUNTIME_EVIDENCE_JSON", ""),
                    os.environ.get("GATE_RUNTIME_PROFILE", ""), edge_hosts, time.time(),
                    native_control_raw=os.environ.get("GATE_NATIVE_CONTROL_JSON", ""),
                    require_native_control=paired == "true", keep_backups=paired == "true")
            except (ValueError, TypeError, OverflowError, RecursionError):
                raise ConfigError("完整线路实测证据无效或缺失；零检测请求") from None
            if not routes:
                raise ConfigError("没有通过真实线路门禁的入口与出口组合；零检测请求")

        group_by = os.environ.get("GROUP_BY", "").strip().lower() or ("exit" if backend == "edgetunnel" else "registered")
        if group_by not in GROUP_BY_CHOICES:
            raise ConfigError(f"GROUP_BY 只能是 {' / '.join(GROUP_BY_CHOICES)}，当前值：{group_by!r}")

        edge_priority = os.environ.get("EDGE_PRIORITY", "static").strip().lower()
        if edge_priority not in ("static", "api"):
            raise ConfigError("EDGE_PRIORITY 只能是 static 或 api")
        raw_probe = os.environ.get("PROBE_443", "true").strip().lower()
        if raw_probe not in ("true", "false", "1", "0"):
            raise ConfigError("PROBE_443 只能是 true、false、1 或 0")

        public_dir = os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public"))
        history_file = os.environ.get("HISTORY_FILE", os.path.join(REPO_DIR, ".gate-history.json")).strip()
        if history_file and Path(history_file).resolve().is_relative_to(Path(public_dir).resolve()):
            raise ConfigError("HISTORY_FILE 必须位于公开产物目录之外")

        concurrency = _env_int("CHECK_CONCURRENCY", 16, minimum=1)
        if concurrency > MAX_CONCURRENCY:
            raise ConfigError(f"CHECK_CONCURRENCY 不能大于 {MAX_CONCURRENCY}")

        incremental = os.environ.get("GATE_INCREMENTAL", "false").strip().lower()
        if incremental not in ("true", "false", "1", "0"):
            raise ConfigError("GATE_INCREMENTAL 只能是 true、false、1 或 0")
        pace_minutes = _env_int("GATE_PACE_MINUTES", 60, minimum=30, maximum=120)
        split_pace = os.environ.get("GATE_SPLIT_PACE", "false").strip().lower()
        if split_pace not in ("true", "false", "1", "0") or (split_pace in ("true", "1") and incremental not in ("true", "1")):
            raise ConfigError("GATE_SPLIT_PACE requires incremental mode and a boolean value")
        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_base=worker_base,
            concurrency=concurrency,
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 0),
            public_dir=public_dir,
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=derive_nodes_url(),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 20),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 10),
            group_by=group_by,
            max_unknown_per_country=_env_int("MAX_UNKNOWN_PER_COUNTRY", 0),
            max_publish_total=_env_int("MAX_PUBLISH_TOTAL", DEFAULT_MAX_PUBLISH_TOTAL, maximum=1000),
            edge_priority=edge_priority,
            probe_443=raw_probe in ("true", "1"),
            history_file=history_file,
            request_budget=_env_int("CHECK_REQUEST_BUDGET", DEFAULT_REQUEST_BUDGET, minimum=1),
            max_worker_error_ratio=_env_float("MAX_WORKER_ERROR_RATIO", 0.5),
            check_backend=backend,
            incremental=incremental in ("true", "1"),
            pace_minutes=pace_minutes,
            split_pace=split_pace in ("true", "1"),
            runtime_quarantine=parse_runtime_quarantine(os.environ.get("GATE_RUNTIME_QUARANTINE", "")),
            require_route_evidence=strict == "true",
            qualified_routes=routes,
            stable_route_identity=stable == "true",
            require_native_control=paired == "true",
            route_publish_limit=_env_int("GATE_ROUTE_PUBLISH_LIMIT", 5, minimum=1, maximum=10),
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(
    pool_size: int = 32,
    retries: int = 2,
    read_retries: int | None = None,
    respect_retry_after: bool = True,
) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        connect=retries,
        read=retries if read_retries is None else read_retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        raise_on_status=False,
        respect_retry_after_header=respect_retry_after,
    )
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析
# ---------------------------------------------------------------------------
class ResponseTooLarge(ValueError):
    """A third-party response exceeded the maximum decoded body size."""


def read_bounded_response(response: requests.Response, limit: int) -> bytes:
    """Read a streaming response with a hard byte limit, including after decompression."""
    declared = nonnegative_int(response.headers.get("Content-Length"))
    if declared is not None and declared > limit:
        raise ResponseTooLarge("Response body too large")
    body = bytearray()
    for chunk in response.iter_content(chunk_size=64 * 1024):
        if len(body) + len(chunk) > limit:
            raise ResponseTooLarge("Response body too large")
        body.extend(chunk)
    return bytes(body)


def fetch_primary_rows(cfg: Config, session: requests.Session) -> list[dict[str, Any]]:
    log("VPN GATE", "获取官方 API")
    with session.get(cfg.vpngate_api, timeout=request_timeout(cfg.http_timeout), stream=True) as resp:
        resp.raise_for_status()
        body = read_bounded_response(resp, MAX_SOURCE_BYTES)
    return parse_csv(body.decode("utf-8-sig", errors="replace"))


def mirror_age_hours(data: Any) -> float | None:
    """镜像 JSON 里若带毫秒时间戳，返回数据距今多少小时；没有则返回 None。"""
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, (int, float)) and not isinstance(item, bool) and item > 1e11:
            return max(0.0, (time.time() - item / 1000.0) / 3600.0)
    return None


def fetch_mirror_rows(cfg: Config, session: requests.Session) -> list[dict[str, Any]]:
    log("VPN GATE", "回退镜像")
    with session.get(cfg.vpngate_mirror, timeout=request_timeout(cfg.http_timeout), stream=True) as resp:
        resp.raise_for_status()
        data = json.loads(read_bounded_response(resp, MAX_SOURCE_BYTES))
    age = mirror_age_hours(data)
    if age is not None and age > 48:
        raise ConfigError(f"镜像数据已有 {age:.0f} 小时没有更新，拒绝消耗检测请求")
    return parse_mirror_json(data)


def collect_sstp_nodes(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], list[Node], str]:
    """依次尝试官方 API 与镜像；只有「解析出至少一个 SSTP(TCP) 候选」才算该数据源可用。"""
    sources = (
        ("vpngate.net/api/iphone", "官方 API", fetch_primary_rows),
        ("github-mirror", "回退镜像", fetch_mirror_rows),
    )
    for source, label, fetch in sources:
        try:
            rows = fetch(cfg, session)
        except ConfigError as exc:
            log("VPN GATE", f"{label}获取失败: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001 - 需要降级到下一个数据源
            log("VPN GATE", f"{label}获取失败: {type(exc).__name__}")
            continue
        nodes = to_sstp_nodes(rows)
        log("VPN GATE", f"{label}: 原始节点 {len(rows)}, SSTP(TCP) 候选 {len(nodes)}")
        if nodes:
            return rows, nodes, source
        log("VPN GATE", f"{label}没有可用候选节点，尝试下一个数据源")
    die("VPN GATE", "官方 API 与回退镜像均未得到可用的 SSTP(TCP) 候选节点")


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            return nonnegative_int(cell(index))

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and (item.get("hostname") or item.get("host")):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        def text_value(*keys: str) -> str:
            for key in keys:
                value = server.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
            return ""

        host = text_value("hostname", "host")
        ip = text_value("ip")
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            return nonnegative_int(server.get(key))

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": text_value("countrylong", "country_long", "country"),
                "country_short": text_value("countryshort", "country_short"),
                "config_b64": text_value("openvpn_configdata_base64", "config_b64"),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not isinstance(config_b64, str) or not config_b64 or len(config_b64) > MAX_CONFIG_B64_LENGTH:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = nonnegative_int(match.group(2))
        if port is None or not 1 <= port <= 65535:
            continue

        raw_host = row.get("host")
        if not isinstance(raw_host, str):
            continue
        host = raw_host.strip()
        # A short VPN Gate name is expanded only after validation.
        host = normalize_hostname(host)
        if not host:
            continue
        if "." not in host:
            host = normalize_hostname(f"{host}.opengw.net")
        if not host:
            continue

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=valid_ip(row.get("ip")) or "",
                country=clean_text(row.get("country_long")),
                country_code=country_code(row.get("country_short")),
                ping=nonnegative_int(row.get("ping")),
                score=nonnegative_int(row.get("score")),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    seen: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        key = (node.host, node.port)
        if key in seen:
            continue
        seen.add(key)
        unique.append(node)
    return unique


def expand_443_candidates(nodes: list[Node]) -> list[Node]:
    """保留原始端口，补充未出现过的 443 候选；实际可用性由检测决定。"""
    original = dedupe_nodes(nodes)
    additional = [replace(node, port=443) for node in original if node.port != 443]
    return dedupe_nodes(original + additional)


def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def classify_network(org: str | None, is_datacenter: bool | None) -> str:
    if is_datacenter is True:
        return "datacenter"
    upper = (org or "").upper()
    if upper:
        if any(re.search(r"(?<![A-Z0-9])" + re.escape(keyword) + r"(?![A-Z0-9])", upper)
               for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(re.search(r"(?<![A-Z0-9])" + re.escape(keyword) + r"(?![A-Z0-9])", upper)
               for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测
# ---------------------------------------------------------------------------
def new_result(
    node: Node, error: str | None = None, worker_error: bool = False,
    *, failure_code: str | None = None,
) -> dict[str, Any]:
    """生成一条「默认失败」的检测结果，后续按 Worker 返回再改写。"""
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": error,
            "failure_code": failure_code,
            "request_submitted": False,
            "worker_error": worker_error,
            "residential": "unknown",
        }
    )
    return result


def as_bool(value: Any) -> bool:
    """严格解析布尔值：字符串 "false" / "0" 不能被当成真。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    if isinstance(value, (int, float)):
        return value == 1
    return False


def login_edgetunnel(session: requests.Session, cfg: Config) -> None:
    """Use the existing /login endpoint; never derive or log admin cookies."""
    parts = urlsplit(cfg.worker_base)
    url = f"https://{parts.netloc}/login"
    try:
        with session.post(url, data={"password": os.environ["EDGETUNNEL_PASSWORD"]},
                          timeout=request_timeout(cfg.check_timeout), allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                raise ValueError("login status")
            payload = json.loads(read_bounded_response(response, MAX_CHECK_RESPONSE_BYTES))
            if not isinstance(payload, dict) or payload.get("success") is not True:
                raise ValueError("login response")
            if not any(c.name == "auth" and c.value and c.secure for c in session.cookies):
                raise ValueError("missing secure auth cookie")
    except Exception:
        raise ConfigError("edgetunnel 登录失败；请检查 DOMAIN、管理员密码及访问限制。本轮停止，不覆盖旧订阅。") from None


def is_resource_limit(body: bytes) -> bool:
    """Recognize explicit resource-limit error pages, not arbitrary occurrences of 1102."""
    return bool(re.search(rb"\berror\s*[:#]?\s*1102\b", body, re.I)
                or re.search(rb"worker\s+exceeded\s+(?:its\s+)?resource\s+limits?\b", body, re.I)
                or re.search(rb"cf-error-code[^>]*>\s*1102\s*<", body, re.I))


def check_one(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result = new_result(node)
    result["request_submitted"] = True
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    try:
        with session.get(url, timeout=request_timeout(timeout), allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                result["error"] = f"HTTP {response.status_code}"
                status = response.status_code
                if status == 429:
                    result["failure_code"] = "rate_limit"
                elif status in (401, 403):
                    result["failure_code"] = "access_denied"
                elif 300 <= status < 400:
                    result["failure_code"] = "redirect"
                else:
                    result["failure_code"] = "http_error"
                result["worker_error"] = True
                if 500 <= status < 600:
                    result["http_status"] = status
                    try:
                        body = read_bounded_response(response, MAX_CHECK_RESPONSE_BYTES)
                    except ResponseTooLarge:
                        result.update(error=FAILURE_LABELS["response_too_large"], failure_code="response_too_large")
                    except (requests.exceptions.RequestException, OSError):
                        pass
                    else:
                        if is_resource_limit(body):
                            result.update(error=FAILURE_LABELS["resource_limit"], failure_code="resource_limit")
                return result

            body = b""
            try:
                body = read_bounded_response(response, MAX_CHECK_RESPONSE_BYTES)
                payload = json.loads(body)
            except ResponseTooLarge:
                result["error"] = FAILURE_LABELS["response_too_large"]
                result["worker_error"] = True
                result["failure_code"] = "response_too_large"
                return result
            except (ValueError, RecursionError):
                if is_resource_limit(body):
                    result.update(error=FAILURE_LABELS["resource_limit"], worker_error=True, failure_code="resource_limit")
                    return result
                result["error"] = "检测地址返回非 JSON，请核对 DOMAIN 是否指向检测 Worker 的 /check"
                result["worker_error"] = True
                result["failure_code"] = "invalid_response"
                return result
        if not isinstance(payload, dict) or "success" not in payload:
            result["error"] = "Worker 返回格式异常"
            result["worker_error"] = True
            result["failure_code"] = "invalid_response"
            return result

        raw_success = payload["success"]
        if not (
            isinstance(raw_success, bool)
            or (isinstance(raw_success, str) and raw_success.strip().lower() in {"true", "false", "1", "0", "yes", "no"})
            or (isinstance(raw_success, (int, float)) and raw_success in (0, 1))
        ):
            result["error"] = FAILURE_LABELS["invalid_response"]
            result["worker_error"] = True
            result["failure_code"] = "invalid_response"
            return result
        success = as_bool(raw_success)
        native = urlsplit(worker_base).path == "/admin/check"
        if native and success:
            ip = valid_ip(payload.get("ip"))
            loc = country_code(payload.get("loc"))
            expected = f"sstp://vpn:vpn@{node.host}:{node.port}"
            if not ip or not loc or payload.get("proxy") != expected:
                result.update(error=FAILURE_LABELS["invalid_response"], worker_error=True,
                              failure_code="invalid_response")
                return result
            # The native trace contains IP and location only. Do not infer ASN or network type.
            payload = {**payload, "exit": {"ip": ip, "country_code": loc}}
        result["success"] = success
        result["status"] = "success" if success else "failed"
        try:
            latency = float(payload.get("responseTime"))
            if not isinstance(payload.get("responseTime"), bool) and math.isfinite(latency) and latency >= 0:
                result["latency_ms"] = latency
        except (TypeError, ValueError, OverflowError):
            pass
        result["colo"] = clean_text(payload.get("colo"), 16) or None
        if not success:
            # Classify remote text, but never persist or publish it.
            error = str(payload.get("error") or payload.get("message") or "").lower()
            if "timeout" in error or "timed out" in error or "超时" in error:
                code = "reported_timeout"
            elif "handshake" in error or "握手" in error:
                code = "reported_handshake"
            else:
                code = "check_failed"
            result["failure_code"] = code
            result["error"] = FAILURE_LABELS[code]

        exit_info = payload.get("exit")
        if not isinstance(exit_info, dict):
            exit_info = {}
        if success and exit_info:
            asn = exit_info.get("asn") or {}
            if not isinstance(asn, dict):  # 有的接口直接返回 ASN 数字
                asn = {"asn": asn if isinstance(asn, (int, str)) and not isinstance(asn, bool) else None}
            org = clean_text(asn.get("org") or asn.get("name"))
            flag = exit_info.get("is_datacenter")
            flag = flag if type(flag) is bool else None
            asn_value = asn.get("asn")
            if isinstance(asn_value, str):
                asn_value = asn_value.upper().removeprefix("AS")
            result["exit"] = {
                "ip": valid_ip(exit_info.get("ip")),
                "country": clean_text(exit_info.get("country")) or None,
                "country_code": country_code(exit_info.get("country_code")) or None,
                "city": clean_text(exit_info.get("city")) or None,
                "continent": clean_text(exit_info.get("continent")) or None,
                "asn": nonnegative_int(asn_value),
                "org": org,
                "is_datacenter": flag,
            }
            result["residential"] = classify_network(org, flag)
        return result
    except requests.exceptions.SSLError:
        code = "tls"
    except requests.exceptions.Timeout:
        code = "timeout"
    except requests.exceptions.ConnectionError as exc:
        # requests wraps urllib3 read timeouts as ConnectionError during streaming.
        code = "timeout" if any(isinstance(arg, ReadTimeoutError) for arg in exc.args) else "connection"
    except Exception:  # noqa: BLE001 - 单节点异常不影响整体，也不打印请求 URL
        code = "worker_error"
    result = new_result(node, error=FAILURE_LABELS[code], worker_error=True, failure_code=code)
    result["request_submitted"] = True
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """Limit outstanding requests, stop on service-wide failures, and honor the run deadline."""
    results: list[dict[str, Any]] = []
    pending = {}
    next_index = 0
    timed_out = 0
    stopped = False
    service_streak = 0
    node_streak = 0
    any_success = False
    diversified = False
    nodes = list(nodes)
    deadline = time.monotonic() + cfg.deadline_s
    pool = ThreadPoolExecutor(max_workers=cfg.concurrency)

    def accept(future):
        nonlocal stopped
        node = pending.pop(future)
        try:
            result = future.result()
        except Exception:
            result = new_result(
                node, error=FAILURE_LABELS["worker_error"], worker_error=True, failure_code="worker_error",
            )
        result["request_submitted"] = True
        results.append(result)
        if result.get("failure_code") in STOP_FAILURE_CODES:
            stopped = True

    # Batch size is at most concurrency; no unbounded queue of Worker requests.
    try:
        while next_index < len(nodes) and not stopped and time.monotonic() < deadline:
            batch_start = len(results)
            width = min(PROBE_CONCURRENCY, cfg.concurrency) if next_index == 0 or service_streak or node_streak else cfg.concurrency
            if node_streak:
                width = min(width, NODE_FAILURE_THRESHOLD - node_streak)
            batch_end = min(next_index + width, len(nodes))
            while next_index < batch_end and time.monotonic() < deadline:
                node = nodes[next_index]
                next_index += 1
                try:
                    pending[pool.submit(check_one, node, session, cfg.worker_base, cfg.check_timeout)] = node
                except RuntimeError:
                    results.append(new_result(
                        node, error=FAILURE_LABELS["submission"], worker_error=True, failure_code="submission",
                    ))
            try:
                for future in as_completed(pending, timeout=max(0.0, deadline - time.monotonic())):
                    accept(future)
            except TimeoutError:
                break
            # Only complete batches of transient HTTP errors count toward a circuit.
            # A mixed/healthy batch resets the streak; node handshake failures are not service failures.
            batch = results[batch_start:]
            if batch and all(r.get("failure_code") == "http_error" and r.get("http_status") in (502, 503, 504) for r in batch):
                service_streak += len(batch)
                if service_streak >= SERVICE_FAILURE_THRESHOLD:
                    batch[-1].update(error=FAILURE_LABELS["service_circuit"], failure_code="service_circuit")
                    stopped = True
            else:
                service_streak = 0
            any_success = any_success or any(r.get("success") for r in batch)
            if not any_success and batch and all(r.get("failure_code") in NODE_FAILURE_CODES for r in batch):
                node_streak += len(batch)
                if node_streak >= NODE_FAILURE_THRESHOLD:
                    batch[-1].update(error=FAILURE_LABELS["node_failure_circuit"], failure_code="node_failure_circuit")
                    stopped = True
                elif not diversified:
                    remaining = nodes[next_index:]
                    stride = max(1, (len(remaining) + 27) // 28)
                    start = getattr(cfg, "probe_epoch", 0) % stride
                    offsets = list(range(start, stride)) + list(range(start))
                    nodes[next_index:] = [n for offset in offsets for n in remaining[offset::stride]]
                    diversified = True
            else:
                node_streak = 0
        # A request may have completed just as the deadline expired.
        for future in list(pending):
            if future.done() and not future.cancelled():
                accept(future)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    for node in pending.values():
        result = new_result(node, error="整体检测超时，未完成", failure_code="deadline")
        result["request_submitted"] = True  # Conservative upper bound; may have been cancelled before sending.
        results.append(result)
        timed_out += 1
    for node in nodes[next_index:]:
        if stopped:
            results.append(new_result(node, error=FAILURE_LABELS["aborted"], failure_code="aborted"))
        else:
            results.append(new_result(node, error="整体检测超时，未完成", failure_code="deadline"))
            timed_out += 1
    if timed_out:
        log("CLOUDFLARE WORKER", f"整体检测超时，{timed_out} 个任务未完成")
    return results, timed_out


def summarize_failures(results: Iterable[dict[str, Any]], limit: int = 12) -> dict[str, int]:
    """Return controlled categories only; never disclose arbitrary remote or exception text."""
    counter: Counter[str] = Counter()
    for item in results:
        if item.get("success"):
            continue
        code = item.get("failure_code")
        if code == "http_error":
            http = re.fullmatch(r"HTTP [1-5]\d{2}", str(item.get("error") or ""))
            label = http.group() if http else FAILURE_LABELS[code]
        elif code in FAILURE_LABELS:
            label = FAILURE_LABELS[code]
        else:
            # Compatibility with existing result dictionaries; match only known literals.
            error = str(item.get("error") or "")
            http = re.match(r"^HTTP ([1-5]\d{2})(?:\s|$)", error)
            if http:
                label = f"HTTP {http.group(1)}"
            elif error.startswith("ConnectionError:"):
                label = "ConnectionError"
            else:
                label = FAILURE_LABELS["unknown"]
        counter[label] += 1
    return dict(counter.most_common(limit))


# ---------------------------------------------------------------------------
# 优选入口
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for index, url in enumerate((u.strip() for u in raw.split(",") if u.strip()), start=1):
        try:
            log("OPTIMAL API", f"请求优选 API #{index}")
            with session.get(url, timeout=request_timeout(min(cfg.http_timeout, 15)), stream=True) as response:
                if response.status_code != 200:
                    log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                    continue
                body = read_bounded_response(response, MAX_ENTRY_RESPONSE_BYTES)
            count = 0
            rejected = 0
            for line in body.decode("utf-8-sig", errors="replace").splitlines():
                if not line.strip():
                    continue
                endpoint = normalize_endpoint(line)
                if endpoint is None:
                    rejected += 1
                elif endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点，丢弃 {rejected} 个格式无效的地址")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API #{index} 失败: {type(exc).__name__}")
    return endpoints


def get_combined_edge_hosts(cfg: Config, session: requests.Session) -> list[str]:
    if cfg.require_route_evidence:
        return list(dict.fromkeys(r.entry for r in cfg.qualified_routes))
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    static = list(cfg.edge_hosts)
    ordered = api_endpoints + static if cfg.edge_priority == "api" else static + api_endpoints
    for endpoint in ordered:
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 合并 {len(combined)} 个, 顺序 {cfg.edge_priority}",
    )
    return combined


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$]", "", clean_text(text)).strip() or "节点"


def group_key(node: dict[str, Any], group_by: str) -> tuple[str, str]:
    """返回 (分组国家码, 国家名)。group_by=exit 时优先用 Worker 实测的出口国家。"""
    if group_by == "exit":
        exit_info = node.get("exit") or {}
        code = country_code(exit_info.get("country_code"))
        if code:
            return code, clean_text(exit_info.get("country"))
    return country_code(node.get("country_code")) or "??", clean_text(node.get("country"))


def count_country_mismatch(nodes: Iterable[dict[str, Any]]) -> int:
    """VPN Gate 登记国家与实测出口国家不一致的节点数。"""
    total = 0
    for node in nodes:
        registered = (node.get("country_code") or "").upper()
        actual = str((node.get("exit") or {}).get("country_code") or "").upper()
        if re.fullmatch(r"[A-Z]{2}", registered) and re.fullmatch(r"[A-Z]{2}", actual) and registered != actual:
            total += 1
    return total


def publish_sort_key(node: dict[str, Any]) -> tuple:
    return (
        node.get("residential") != "residential",
        -stability_score(node),
        node.get("latency_ms") is None,
        node.get("latency_ms") or 0,
        node.get("port") != 443,
        str(node.get("host") or ""),
        int(node.get("port") or 0),
    )


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    duration_s: float,
    timed_out: int,
    group_by: str = "registered",
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        code, raw_name = group_key(node, group_by)
        name = raw_name or COUNTRY_ZH.get(code) or code
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(
            key=publish_sort_key
        )

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),  # Legacy field: planned candidates, including skipped tasks.
        "submitted": sum(1 for r in results if r.get("request_submitted", True)),
        "not_submitted": sum(1 for r in results if not r.get("request_submitted", True)),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "country_mismatch": count_country_mismatch(available),
        "fail_reasons": summarize_failures(results),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "build": build_info(),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "group_by": group_by,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def select_for_publish(data: dict[str, Any], cfg: Config) -> list[tuple[str, dict[str, Any]]]:
    """挑出要写进 nodes.txt 的节点。

    - 住宅 / 机房 / 未知三类各有独立的每国配额；0 表示不限制
    - 按规范化主机名去重：先在全局按既有排序规则确定每个主机的唯一候选，
      再应用分组配额；不因分组遍历顺序而选中较差的重复项
    - MAX_PUBLISH_TOTAL > 0 时，再按既有全局顺序截取前 N 个。
      此上限仅控制发布行数，不限制实际使用时的新连接数量
    """
    selected: list[tuple[str, dict[str, Any]]] = []
    seen_hosts: set[str] = set()
    limits = {
        "residential": cfg.max_residential_per_country,
        "datacenter": cfg.max_datacenter_per_country,
        "unknown": cfg.max_unknown_per_country,
    }
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    best_by_host: dict[str, tuple[str, dict[str, Any]]] = {}
    now = time.time()
    if cfg.require_route_evidence:
        # A Worker organization guess is not a verified residential classification.
        for _, group in ordered:
            for row in group["nodes"]:
                if row.get("residential") == "residential":
                    row["residential"] = "unknown"

    def permitted(node):
        return not runtime_quarantined(node.get("host"), node.get("port"), cfg) and (
            not cfg.require_route_evidence or gate_route_quality.choose(cfg, node, now) is not None)

    def ranking(node):
        if not cfg.require_route_evidence:
            return publish_sort_key(node)
        # Use one ordering at every cap. A route eliminated during host
        # deduplication or country selection cannot win the global comparison.
        route = gate_route_quality.choose(cfg, node, now)
        return (node.get("residential") != "residential", -stability_score(node),
                route.selection_cost, str(node.get("host")), node.get("port"))

    for code, group in ordered:
        for node in group["nodes"]:
            if not permitted(node):
                continue
            host_key = str(node.get("host") or "").lower()
            previous = best_by_host.get(host_key)
            if previous is None or (ranking(node), code) < (ranking(previous[1]), previous[0]):
                best_by_host[host_key] = (code, node)
    # The same measured egress may be advertised by several SSTP hostnames.
    # Prefer stable routes before comparing client latency, never merge unknowns.
    if cfg.require_route_evidence:
        best_by_exit = {}
        for host_key, (code, node) in best_by_host.items():
            route = gate_route_quality.choose(cfg, node, now)
            if route.expected_exit:
                rank = (ranking(node), host_key)
                key = route.expected_exit
                if key not in best_by_exit or rank < best_by_exit[key]:
                    best_by_exit[key] = rank
        for host_key, (_, node) in list(best_by_host.items()):
            route = gate_route_quality.choose(cfg, node, now)
            if route.expected_exit and best_by_exit[route.expected_exit][-1] != host_key:
                del best_by_host[host_key]
    for code, group in ordered:
        counters: Counter[str] = Counter()
        for node in sorted(filter(permitted, group["nodes"]), key=ranking):
            kind = node.get("residential")
            if kind not in limits:
                kind = "unknown"
            host_key = str(node.get("host") or "").lower()
            if host_key in seen_hosts or host_key not in best_by_host:
                continue
            winning_code, winning_node = best_by_host[host_key]
            if winning_code != code or winning_node is not node:
                continue
            limit = limits[kind]
            if limit and counters[kind] >= limit:
                continue
            seen_hosts.add(host_key)
            counters[kind] += 1
            selected.append((code, node))

    cap = cfg.max_publish_total
    if cfg.require_route_evidence:
        cap = min(cap or cfg.route_publish_limit, cfg.route_publish_limit)
    if cap > 0 and len(selected) > cap:
        best = sorted(range(len(selected)), key=lambda i: ranking(selected[i][1]))[:cap]
        keep = set(best)
        selected = [item for i, item in enumerate(selected) if i in keep]
    return selected


FREE_DAILY_REQUESTS = 100_000  # Cloudflare Workers 免费版的日请求额度（以 Cloudflare 当前说明为准）
TEST_INTERVALS_MIN = (5, 10, 30)


def estimate_client_load(lines: int) -> dict[int, int]:
    """单客户端、每条记录每次探测恰好一次请求时的情景估算，不是计费预测。"""
    return {minutes: lines * (1440 // minutes) for minutes in TEST_INTERVALS_MIN}


def stable_route_remark(entry: str, host: str, port: int) -> str:
    key = f"{entry}\0{host.lower()}\0{port}".encode()
    return "Gate-" + hashlib.sha256(key).hexdigest()[:20]


def stable_entry(edge_hosts: list[str], host: str, port: int) -> str:
    """Rendezvous hashing: order-independent, minimal remapping on pool changes."""
    return max(set(edge_hosts), key=lambda entry: (stable_route_remark(entry, host, port), entry))


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    lines: list[str] = []
    counters: dict[tuple[str, str], int] = {}
    for index, (code, node) in enumerate(select_for_publish(data, cfg)):
        group = data["countries"][code]
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        kind_key = node.get("residential") if node.get("residential") in ("residential", "datacenter") else "unknown"
        counters[(code, kind_key)] = counters.get((code, kind_key), 0) + 1
        kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[kind_key]
        if cfg.require_route_evidence:
            route = gate_route_quality.choose(cfg, node, time.time())
            if route is None or route.entry not in edge_hosts:
                raise ConfigError("完整线路证据已过期或入口不匹配；拒绝发布")
            entry = route.entry
        elif cfg.stable_route_identity:
            entry = stable_entry(edge_hosts, node['host'], node['port'])
        else:
            entry = edge_hosts[index % len(edge_hosts)]
        link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
        remark = (stable_route_remark(entry, node['host'], node['port']) if cfg.stable_route_identity
                  else sanitize_remark(f'{name}-{kind}-{counters[(code, kind_key)]:02d}'))
        lines.append(f"{entry}#{remark}${link}")
    if cfg.stable_route_identity:
        lines.sort()
    return "\n".join(lines) + ("\n" if lines else "")


def record_publish_counts(data: dict[str, Any], cfg: Config) -> None:
    """在产物序列化之前记录各地和全局实际发布数。"""
    selected = select_for_publish(data, cfg)
    published = Counter(code for code, _ in selected)
    chosen = {id(node) for _, node in selected}
    for code, group in data["countries"].items():
        group["published"] = published.get(code, 0)
        for node in group["nodes"]:
            node["published"] = id(node) in chosen
    data["stats"]["published"] = sum(published.values())


def log_country_table(data: dict[str, Any]) -> None:
    """只读取已计算的统计数据。"""
    ordered = sorted(data["countries"].items(), key=lambda kv: (-kv[1]["count"], kv[0]))
    for code, group in ordered:
        log(
            "COUNTRIES",
            f"{code} {group['name']}: 成功 {group['count']} / 住宅 {group['residential']} / "
            f"机房 {group['datacenter']} / 未知 {group['unknown']} / 发布 {group['published']}",
        )


def stage_text(path: str, text: str) -> str:
    """Prepare a unique same-directory file; never follow predictable temp links."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".gate-stage-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        return temp_path
    except BaseException:
        os.unlink(temp_path)
        raise


def atomic_write_text(path: str, text: str) -> None:
    temp_path = stage_text(path, text)
    try:
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def replace_output_set(items: list[tuple[str, str]]) -> None:
    """Stage all outputs first, and roll back completed replacements on I/O failure.

    Requires a single publisher. This is not a crash-atomic multi-file transaction.
    """
    staged: dict[str, str] = {}
    backups: dict[str, str] = {}
    replaced: list[str] = []
    retain_backups = False
    try:
        for path, text in items:
            if os.path.lexists(path) and (os.path.islink(path) or not os.path.isfile(path)):
                raise OSError("output is not a regular file")
            staged[path] = stage_text(path, text)
            if os.path.exists(path):
                fd, backup = tempfile.mkstemp(prefix=".gate-backup-", dir=os.path.dirname(os.path.abspath(path)))
                os.close(fd)
                backups[path] = backup
                shutil.copy2(path, backup)
        try:
            for path, _ in items:
                os.replace(staged[path], path)
                replaced.append(path)
        except BaseException:
            try:
                for path in reversed(replaced):
                    if path in backups:
                        os.replace(backups[path], path)
                    else:
                        os.unlink(path)
            except OSError as exc:
                retain_backups = True
                raise OSError("output rollback failed; do not publish; backup files retained") from exc
            raise
    finally:
        for temp_path in staged.values():
            if os.path.exists(temp_path):
                os.unlink(temp_path)
        if not retain_backups:
            for temp_path in backups.values():
                if os.path.exists(temp_path):
                    os.unlink(temp_path)


def output_evidence(cfg):
    enabled = os.environ.get("GATE_LOCAL_OUTPUT_BINDING", "").strip()
    if not enabled:
        return None
    path = os.environ.get("GATE_SHADOW_JOURNAL", "").strip()
    if enabled != "true" or not path or not os.environ.get("GATE_LOCAL_OUTPUT_JOURNAL", "").strip():
        raise ValueError("local output binding requires both private journals")
    return gate_output_binding.manifest(ObservationJournal(path,cfg.public_dir),scope_for(cfg))


def strict_public_view(data, cfg, nodes_text):
    """Keep only published, fully matched routes in public JSON and the dashboard."""
    import gate_runtime_guard
    now = time.time()
    gate_route_quality.verify_subscription(nodes_text, cfg, now)
    endpoints = gate_runtime_guard.endpoints(nodes_text)
    selected = select_for_publish(data, cfg)
    keys = [(n["host"].lower(), n["port"]) for _, n in selected]
    if (len(set(keys)) != len(keys) or sorted(keys) != sorted(endpoints)
            or data["stats"]["published"] != len(keys)):
        raise ConfigError("strict subscription and dashboard membership differ")
    countries = {}
    visible = []
    for code, node in selected:
        if (node.get("published") is not True or "exit" not in node
                or gate_route_quality.choose(cfg, node, now) is None):
            raise ConfigError("missing verified Worker exit in published data")
        if code not in countries:
            countries[code] = dict(data["countries"][code], nodes=[])
        countries[code]["nodes"].append(node)
        visible.append(node)
    for group in countries.values():
        group["count"] = group["published"] = len(group["nodes"])
        group["residential"] = 0
        group["datacenter"] = sum(n.get("residential") == "datacenter" for n in group["nodes"])
        group["unknown"] = group["count"] - group["datacenter"]
    dc = sum(g["datacenter"] for g in countries.values())
    stats = dict(data["stats"], countries=len(countries), residential_est=0, datacenter_est=dc,
                 unknown_est=len(visible)-dc, country_mismatch=count_country_mismatch(visible))
    return dict(data, countries=countries, stats=stats, strict_publication=True)


def write_outputs(data: dict[str, Any], cfg: Config, nodes_text: str, *, expected_snapshot=None, expected_evidence=None) -> tuple[str, str, str]:
    if not nodes_text.strip():
        die("RESULT", "订阅为空，本次不发布（保留上一次产物）")
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    if cfg.require_route_evidence:
        data = strict_public_view(data, cfg, nodes_text)
    serialized_data = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>out.textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>out.textContent='加载失败: '+e)</script></html>"
        )
    items = [(data_path, serialized_data), (html_path, html), (nodes_path, nodes_text)]
    output_journal = os.environ.get("GATE_LOCAL_OUTPUT_JOURNAL", "").strip()
    evidence = output_evidence(cfg)
    if expected_evidence is not None and evidence != expected_evidence:
        raise JournalError("observation version changed before publication")
    if output_journal:
        gate_output_journal.publish(output_journal, cfg.public_dir, items, evidence=evidence, **({"expected_snapshot": expected_snapshot} if expected_snapshot is not None else {}))
    else:
        replace_output_set(items)
    return data_path, html_path, nodes_path


def write_step_summary(data: dict[str, Any], nodes_count: int | None, cfg: Config, reason: str = "") -> None:
    monitor_path = os.environ.get("GATE_MONITOR_METRICS_PATH", "").strip()
    if monitor_path:
        try:
            save_run_metrics(Path(monitor_path), data, nodes_count)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            log("MONITOR", f"聚合监控统计保存失败（{type(exc).__name__}）")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 原始候选 | {stats['sstp_nodes']} |\n",
        f"| 新增 443 候选 | {stats.get('extra_443_candidates', 0)} |\n",
        f"| 去重后候选 | {stats.get('unique_candidates', stats['checked'])} |\n",
        f"| 计划检测 | {stats['checked']} |\n",
        f"| 已提交（请求数上界） | {stats.get('submitted', stats['checked'])} |\n",
        f"| 未提交 | {stats.get('not_submitted', 0)} |\n",
        f"| 本轮请求预算（含登录） | {cfg.request_budget} |\n",
        f"| 节点检测上限（不含登录） | {cfg.effective_request_limit} |\n",
        f"| 超时未完成 | {stats['timed_out']} |\n",
        f"| 检测成功 | {stats['success']} |\n",
        f"| 未成功（含未检测） | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 发布节点行数 | {nodes_count if nodes_count is not None else '未发布'} |\n",
        *(
            [
                "| 客户端自动测速估算（5 / 10 / 30 分钟间隔，次/天）| "
                + " / ".join(f"{v:,}" for v in estimate_client_load(nodes_count).values())
                + " |\n"
            ]
            if nodes_count
            else []
        ),
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 |\n| :--- | ---: | ---: |\n")
        for group in top:
            code = country_code(group["code"]) or "??"
            label = COUNTRY_ZH.get(code, code)
            rows.append(f"| {label}（{code}）| {group['count']} | {group['residential']} |\n")
    mismatch = stats.get("country_mismatch", 0)
    if mismatch:
        rows.append(f"\n登记国家与实测出口国家不一致的节点：{mismatch} 个（GROUP_BY={data.get('group_by', 'registered')}）\n")
    reasons = stats.get("fail_reasons") or {}
    if reasons:
        rows.append("\n**失败原因 Top**\n\n| 原因 | 数量 |\n| :--- | ---: |\n")
        for category, count in reasons.items():
            rows.append(f"| {category} | {count} |\n")
    if reason:
        rows.append(f"\n**本轮未发布：** {reason}。旧 Pages 产物保持原状。\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main(*, check_config: bool = False) -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    try:
        _env_int("GATE_DAILY_REQUEST_LIMIT", 1000, minimum=1, maximum=1000)
        min_publish_lines = _env_int("GATE_MIN_PUBLISH_LINES", 1, minimum=1, maximum=5000)
        if cfg.deadline_s > 1800 or cfg.check_timeout > 120:
            raise ConfigError("预算保护要求 CHECK_DEADLINE ≤ 1800 且 CHECK_TIMEOUT ≤ 120")
    except ConfigError as exc:
        die("配置", str(exc))

    # Restore only previously committed bytes before opening live evidence.
    # A missing or damaged observation DB must not strand mixed output files.
    # The usual preflight below still requires the live evidence manifest.
    if os.environ.get("GATE_LOCAL_OUTPUT_BINDING", "").strip() == "true":
        try:
            recovery_path = os.environ.get("GATE_LOCAL_OUTPUT_JOURNAL", "").strip()
            if not recovery_path or not os.environ.get("GATE_SHADOW_JOURNAL", "").strip():
                raise ValueError("both private journal paths required")
            restored = gate_output_journal.recover_bound_snapshot(
                recovery_path, cfg.public_dir, scope_for(cfg), repair=not check_config)
            if restored:
                log("OUTPUT", "已恢复上一完整发布快照；当前可用性未经确认，仍需核验观测证据")
        except (OSError, ValueError, sqlite3.Error, RecursionError):
            die("OUTPUT", "本地快照恢复不可核验；零检测请求，不批准新发布")

    catalog_path = os.environ.get("GATE_EXIT_CATALOG", "").strip()
    catalog = None
    if catalog_path:
        try:
            if cfg.check_backend != "edgetunnel":
                raise ValueError("catalog requires native backend")
            catalog = load_catalog(catalog_path, cfg.public_dir)
        except (OSError, ValueError, OverflowError, RecursionError):
            die("配置", "出口属性目录无效；不发检测请求，不覆盖旧订阅")

    journal = None
    journal_path = os.environ.get("GATE_SHADOW_JOURNAL", "").strip()
    if journal_path:
        try:
            if os.environ.get("GITHUB_ACTIONS") == "true" and not gate_staging.allowed(journal_path):
                raise JournalError("local journal is not a cloud authority")
            journal = ObservationJournal(journal_path, cfg.public_dir)
        except (OSError, ValueError, sqlite3.Error):
            die("JOURNAL", "旁路观测记录不可用；不发检测请求，不覆盖旧订阅")

    publish_policy = None
    raw_policy = os.environ.get("GATE_EXPERIMENTAL_PUBLISH_GUARD", "").strip()
    if raw_policy:
        try:
            if journal is None:
                raise JournalError("experimental guard requires private local journal")
            publish_policy = parse_policy(raw_policy)
            journal.snapshot(scope_for(cfg), verify_integrity=True)
        except (OSError, ValueError, TypeError, sqlite3.Error):
            die("JOURNAL", "实验发布保护配置无效；零检测请求，不覆盖旧订阅")

    shadow_membership = os.environ.get("GATE_SHADOW_MEMBERSHIP", "").strip()
    if shadow_membership:
        try:
            if shadow_membership != "true" or publish_policy is None or journal is None:
                raise JournalError("membership audit requires local experimental guard")
            gate_member_shadow.read(journal, scope_for(cfg), publish_policy, as_of=time.time())
        except (OSError, ValueError, TypeError, sqlite3.Error):
            die("JOURNAL", "成员审计不可用；零检测请求，不覆盖旧订阅")

    output_journal = os.environ.get("GATE_LOCAL_OUTPUT_JOURNAL", "").strip()
    if output_journal or os.environ.get("GATE_LOCAL_OUTPUT_BINDING", "").strip():
        try:
            evidence = output_evidence(cfg)
            recovered = gate_output_journal.preflight(output_journal, cfg.public_dir, repair=not check_config, evidence=evidence)
            if recovered:
                log("OUTPUT", "已恢复中断的本地发布事务")
        except (OSError, ValueError, sqlite3.Error):
            die("OUTPUT", "本地发布事务不可核验；零检测请求，不覆盖旧订阅")

    pool_mode = os.environ.get("GATE_EXPERIMENTAL_PERSISTENT_POOL", "").strip()
    if pool_mode:
        if (pool_mode != "true" or not shadow_membership or publish_policy is None or not output_journal
                or os.environ.get("GATE_LOCAL_OUTPUT_BINDING") != "true"):
            die("JOURNAL", "持久成员实验要求状态审计及绑定发布事务；零检测请求")
    if check_config:
        if not Path(cfg.template_html).is_file():
            die("配置", "缺少仪表盘模板 web/index.html")
        limit = f"{cfg.effective_request_limit} 次"
        log("配置自检", f"检测地址格式通过；实际运行时每轮最多送检：{limit}。")
        log("配置自检", f"检测模式：{cfg.check_backend}；国家分组：{cfg.group_by}")
        log("配置自检", f"MAX_PUBLISH_TOTAL={cfg.max_publish_total}（0 表示不限量）。")
        log("配置自检", f"运行异常隔离端点：{len(cfg.runtime_quarantine)} 个。")
        log("配置自检", "本次检测请求 0 次。服务连通性和 Secret 指向的实际服务需在线确认。")
        return

    fetch_session = make_session(pool_size=4)
    check_session = make_session(pool_size=cfg.concurrency, retries=0)
    log("CONFIG", f"并发 {cfg.concurrency}, 单节点超时 {cfg.check_timeout}s, 整体截止 {cfg.deadline_s}s, 分组方式 {cfg.group_by}")

    try:
        rows, sstp_nodes, source = collect_sstp_nodes(cfg, fetch_session)
    except SystemExit:
        data = build_outputs([], 0, 0, "unavailable", time.time() - started, 0, cfg.group_by)
        write_step_summary(data, None, cfg, "数据源没有可用的候选，本轮检测请求为零")
        raise
    raw_count = len(rows)
    sstp_count = len(sstp_nodes)

    original_nodes = dedupe_nodes(sstp_nodes)
    candidates = expand_443_candidates(original_nodes) if cfg.probe_443 else original_nodes
    extra_443 = len(candidates) - len(original_nodes)
    unique_nodes = prioritize(candidates)
    deduped_count = len(unique_nodes)
    unique_nodes = [n for n in unique_nodes if not runtime_quarantined(n.host, n.port, cfg)]
    runtime_quarantine_count = deduped_count - len(unique_nodes)
    if cfg.require_route_evidence:
        now = time.time()
        unique_nodes = [n for n in unique_nodes if gate_route_quality.choose(cfg, {"host": n.host, "port": n.port}, now)]
        if not unique_nodes:
            die("RUNTIME", "没有已通过完整线路实测的候选；零检测请求，不覆盖旧订阅")
    if cfg.runtime_quarantine:
        log("RUNTIME", f"隔离 {runtime_quarantine_count} 个候选端点；不送检，不参与新订阅")
        if not unique_nodes:
            die("RUNTIME", "没有未隔离候选；不送检，旧订阅不得视为安全")
    # Keep the entire candidate pool for incremental exploration; only legacy truncates here.
    if not cfg.incremental:
        unique_nodes = unique_nodes[: cfg.effective_request_limit]
    history = {}
    if cfg.incremental and cfg.history_file:
        try:
            history = load_history(cfg.history_file)
        except (OSError, ValueError):
            log("HISTORY", "历史记录不可用；从无历史探索开始")

    log("VPN GATE", f"原始节点 {raw_count}, SSTP {sstp_count}, 新增 443 候选 {extra_443}, 去重后 {deduped_count}, 候选池 {len(unique_nodes)}")
    log("CLOUDFLARE WORKER", f"计划检测上限: {min(len(unique_nodes), cfg.effective_request_limit)}，本轮请求预算（含登录） {cfg.request_budget}")

    login_cost = int(cfg.check_backend == "edgetunnel")
    if not unique_nodes or cfg.effective_request_limit < 1:
        die("BUDGET", "没有可送检端点或预算不足以同时承担登录及检测；零检测请求，不覆盖旧订阅")
    reservation_started = time.time()
    reservation_monotonic = time.monotonic()
    try:
        daily_limit = _env_int("GATE_DAILY_REQUEST_LIMIT", 1000, minimum=1, maximum=1000)
        ledger_mode = os.environ.get("GATE_BUDGET_BACKEND", "auto")
        if ledger_mode not in ("auto", "git", "local") or (os.environ.get("GITHUB_ACTIONS") == "true" and ledger_mode == "local"):
            raise BudgetError("invalid budget backend")
        if os.environ.get("GITHUB_ACTIONS") == "true" or ledger_mode == "git":
            store = GitStore(REPO_DIR, init=os.environ.get("GATE_INIT_BUDGET") == "true")
        else:
            default_path = str(Path(cfg.history_file).with_name(".gate-budget.sqlite")) if cfg.history_file else os.path.join(REPO_DIR, ".gate-budget.sqlite")
            budget_path = Path(os.environ.get("GATE_BUDGET_FILE", default_path)).resolve()
            if budget_path.is_relative_to(Path(cfg.public_dir).resolve()):
                raise BudgetError("budget file must be outside public directory")
            store = LocalStore(budget_path)
        budget = configured_budget(store, daily_limit, cfg.public_dir)
        requested = min(len(unique_nodes), cfg.effective_request_limit) + login_cost
        lease, allowance, budget_status = budget.reserve(requested, minimum=1 + login_cost,
            **({"pace_seconds": cfg.pace_minutes * 60, "split_pace": cfg.split_pace} if cfg.incremental else {}))
        if not lease:
            die("BUDGET", f"{budget_status}；本轮零检测请求，不覆盖旧订阅")
        cfg = replace(cfg, probe_epoch=budget.probe_epoch)
        if cfg.incremental:
            unique_nodes = plan(unique_nodes, history, allowance - login_cost, cfg.probe_epoch, time.time(), scope_for(cfg))
        else:
            unique_nodes = unique_nodes[:allowance - login_cost]
        log("BUDGET", f"已持久化预留 {allowance} 次（含登录 {login_cost}）；计划送检 {len(unique_nodes)}")
    except (BudgetError, ConfigError):
        die("BUDGET", "预算账本不可用或配置无效；本轮零检测请求，不覆盖旧订阅")

    if cfg.check_backend == "edgetunnel":
        # Admin credentials/cookies must not be sent via the unrelated fetch session.
        check_session.trust_env = False
    check_session = ReservedSession(check_session, allowance, reservation_started, reservation_monotonic)
    if cfg.check_backend == "edgetunnel":
        try:
            login_edgetunnel(check_session, cfg)
        except ConfigError as exc:
            try:
                budget.finish(lease, login_cost, cooldown=3600)
            except BudgetError:
                pass
            die("CLOUDFLARE WORKER", str(exc))
        log("CLOUDFLARE WORKER", "管理员登录成功；额外 1 次登录请求。")
    check_started = time.time()
    try:
        results, timed_out = check_all(unique_nodes, check_session, cfg)
    finally:
        check_session.seal()
    elapsed = time.time() - check_started

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]

    log("CLOUDFLARE WORKER", f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, 用时 {elapsed:.1f}s")
    for reason, count in summarize_failures(results).items():
        log("CLOUDFLARE WORKER", f"  失败原因: {reason} × {count}")

    journal_failed = False
    observation_stamp = None
    if journal is not None:
        try:
            observation_stamp = time.time()
            journal.record(uuid.uuid4().hex, scope_for(cfg), observation_stamp, results)
        except (OSError, ValueError, sqlite3.Error):
            journal_failed = True
            log("JOURNAL", "旁路观测保存失败；仍结算预算，不发布新订阅")

    submitted = sum(1 for result in results if result.get("request_submitted"))
    log("CLOUDFLARE WORKER", f"已提交 {submitted}，未提交 {len(results) - submitted}")
    stop_codes = {r.get("failure_code") for r in results} & STOP_FAILURE_CODES
    cooldown = 3600 if stop_codes - {"node_failure_circuit"} else (600 if stop_codes else 0)
    try:
        charged = budget.finish(lease, max(submitted + login_cost, check_session.attempts), cooldown=cooldown)
        log("BUDGET", f"本轮请求上界 {submitted + login_cost}；滚动保护窗口已用 {charged}/{daily_limit}")
    except BudgetError:
        die("BUDGET", "预算结算失败；预留额度保留，不覆盖旧订阅")
    if journal_failed:
        die("JOURNAL", "观测保存失败；不覆盖旧订阅")
    if shadow_membership:
        try:
            counts = gate_member_shadow.update(journal, scope_for(cfg), publish_policy,
                as_of=observation_stamp, results=results)
            log("JOURNAL", f"私有成员审计（不影响订阅）: {counts}")
        except (OSError, ValueError, TypeError, sqlite3.Error):
            die("JOURNAL", "成员审计失败；预算已结算，不覆盖旧订阅")
    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    reason = ""
    if stop_codes:
        reason = "检测服务触发保护（" + "、".join(FAILURE_LABELS[code] for code in sorted(stop_codes)) + "）"
    elif timed_out:
        reason = "整轮检测未在截止时间内完成"
    elif not success:
        reason = "本轮没有成功检测结果"
    elif len(worker_errors) / max(1, submitted) > cfg.max_worker_error_ratio:
        reason = "检测服务异常比例超过发布保护阈值"
    elif ratio < cfg.min_success_ratio:
        reason = f"检测成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}"
    if reason:
        # A failed publication must not erase definite endpoint observations.
        # Do not learn from service failures, incomplete rounds or ambiguous errors.
        # History is private scheduling evidence only; public bytes stay untouched.
        if (cfg.incremental and cfg.history_file and not timed_out and not worker_errors
                and not (stop_codes - {"node_failure_circuit"})):
            definite = [r for r in results if r.get("request_submitted") is True
                        and (r.get("success") is True or r.get("failure_code") in
                             {"reported_timeout", "reported_handshake", "check_failed"})]
            if definite:
                history = record_history(history, definite, scope=scope_for(cfg))
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(cfg.history_file)), exist_ok=True)
                    atomic_write_text(cfg.history_file, json.dumps({"version": 1, "nodes": history}, separators=(",", ":")))
                    log("HISTORY", f"本轮未发布；保存 {len(definite)} 条明确观测供后续调度")
                except OSError:
                    log("HISTORY", "未发布轮次的历史保存失败；旧订阅保持原状")
        data = build_outputs(results, raw_count, sstp_count, source, time.time() - started, timed_out, cfg.group_by)
        data["stats"].update(extra_443_candidates=extra_443, unique_candidates=deduped_count)
        write_step_summary(data, None, cfg, reason)
        die("RESULT", reason + "；本次不发布（保留上一次产物）")

    if cfg.history_file:
        if not cfg.incremental:
            try:
                history = load_history(cfg.history_file)
            except (OSError, ValueError) as exc:
                log("HISTORY", f"历史记录读取失败（{type(exc).__name__}），本轮从空历史开始")
        history = record_history(history, results, scope=scope_for(cfg) if cfg.incremental else None)
        log("HISTORY", f"保留 {len(history)} 个端点的近期检测历史")

    metadata_counts = None
    if cfg.check_backend == "edgetunnel":
        for row in success:
            row["exit_observation"] = "worker_trace_only"
            row["client_exit_verified"] = False
        if catalog is not None:
            metadata_counts = enrich_native(results, catalog, classify_network, clean_text)

    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        duration_s=time.time() - started,
        timed_out=timed_out,
        group_by=cfg.group_by,
    )

    data["stats"]["extra_443_candidates"] = extra_443
    data["stats"]["unique_candidates"] = deduped_count
    data["stats"]["request_budget"] = cfg.request_budget
    data["stats"]["node_check_limit"] = cfg.effective_request_limit
    data["stats"]["runtime_quarantined_candidates"] = runtime_quarantine_count
    data["check_backend"] = cfg.check_backend
    if metadata_counts is not None:
        data["stats"]["exit_metadata_catalog"] = metadata_counts
    if cfg.incremental:
        data["stats"]["incremental"] = True
        data["stats"]["history_reused_as_results"] = 0
        data["stats"]["pace_minutes"] = cfg.pace_minutes
    expected_snapshot = None
    expected_evidence = None
    if pool_mode:
        try:
            expected_evidence = output_evidence(cfg)
            previous, expected_snapshot, linked = gate_output_journal.committed_snapshot(
                output_journal, cfg.public_dir, evidence=expected_evidence)
            pool, context, old_keys, current_keys, retained_keys = gate_member_shadow.publication_members(
                journal, scope_for(cfg), publish_policy, as_of=time.time(), stamp=observation_stamp,
                results=results, previous=previous[0], linked=linked)
            # Render membership separately from current-run metrics.
            pooled = build_outputs(pool, raw_count, sstp_count, source, time.time()-started, timed_out, cfg.group_by)
            data['countries'] = pooled['countries']
            for key in ('countries','residential_est','datacenter_est','unknown_est','country_mismatch'):
                data['stats'][key] = pooled['stats'][key]
            data['pool'] = {'version':1,'context':context}
            data['stats']['pool_eligible_current'] = len(current_keys)
            data['stats']['pool_eligible_retained'] = len(retained_keys)
            chosen = [node for _,node in select_for_publish(data,cfg)]
            from gate_observations import subject_identity
            chosen_ids = {subject_identity(r) for r in chosen}
            if not chosen:
                raise JournalError('no qualified pool members')
            if not (chosen_ids & current_keys) and chosen_ids == old_keys:
                reason = "没有已验证的新成员或成员变化；保留旧订阅，当前可用性未经确认"
                write_step_summary(data,None,cfg,reason)
                die("JOURNAL",reason)
            data['stats']['pool_published_retained'] = len(chosen_ids & retained_keys)
            data['stats']['pool_published_current'] = len(chosen_ids & current_keys)
            for group in data['countries'].values():
                for r in group['nodes']:
                    if r.get('pool_origin')=='retained':
                        r['success']=None
            log("JOURNAL",f"实验成员池：本轮合格 {len(current_keys)}，历史合格 {len(retained_keys)}；历史非本轮成功")
        except (OSError, ValueError, TypeError, sqlite3.Error):
            die("JOURNAL", "持久成员证据不足或不可核验；旧订阅保持原状，当前可用性未经确认")
    elif publish_policy is not None:
        try:
            counts, allowed = inspect_proposal(journal, scope_for(cfg),
                [node for _, node in select_for_publish(data, cfg)], as_of=time.time(), policy=publish_policy)
            log("JOURNAL", f"实验发布证据计数: {counts}；非实际可用性保证")
        except (OSError, ValueError, TypeError, sqlite3.Error):
            die("JOURNAL", "实验发布证据不可核验；旧订阅保持原状，当前可用性未经确认")
        if not allowed:
            reason = "实验发布证据不足；旧订阅当前可用性未经确认"
            write_step_summary(data, None, cfg, reason)
            die("JOURNAL", reason + "；不覆盖旧订阅")
    edge_hosts = get_combined_edge_hosts(cfg, fetch_session)
    # 先生成并校验订阅内容，通过后才写任何文件，避免空订阅覆盖上一份结果
    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    if cfg.require_route_evidence and nodes_text.strip():
        try:
            gate_route_quality.verify_subscription(nodes_text, cfg, time.time())
        except ValueError:
            die("RUNTIME", "完整线路发布核验失败；保留旧订阅，旧订阅不代表安全")
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    if nodes_count == 0:
        reason = f"检测成功 {len(success)} 个，但按当前配置筛选后订阅为空"
        write_step_summary(data, None, cfg, reason)
        die("RESULT", reason + "；本次不发布（保留上一次产物）")

    if nodes_count < min_publish_lines:
        reason = f"本轮发布数量 {nodes_count} 低于配置下限 {min_publish_lines}"
        write_step_summary(data, None, cfg, reason)
        die("RESULT", reason + "；本次不发布（保留上一次产物，可能已过期）")

    record_publish_counts(data, cfg)
    if data["stats"]["published"] != nodes_count:
        reason = "发布统计与订阅行数不一致"
        write_step_summary(data, None, cfg, reason)
        die("RESULT", reason + "，拒绝发布")
    log_country_table(data)
    if data["stats"]["country_mismatch"]:
        log(
            "RESULT",
            f"有 {data['stats']['country_mismatch']} 个节点的登记国家与实测出口国家不一致"
            f"（当前 GROUP_BY={cfg.group_by}）",
        )
    log(
        "RESULT",
        f"节点漏斗: 原始 {raw_count} → SSTP {sstp_count} + 443 候选 {extra_443} → 去重 {deduped_count} → 送检 {len(unique_nodes)}"
        f" → 成功 {len(success)} → 发布 {nodes_count}",
    )
    load = estimate_client_load(nodes_count)
    log(
        "RESULT",
        f"订阅 {nodes_count} 条。假设单客户端每条记录每次探测恰好一次请求，仅测速每天约 {load[5]:,} 次（5 分钟间隔）/ "
        f"{load[10]:,} 次（10 分钟）/ {load[30]:,} 次（30 分钟）请求，不含实际浏览产生的连接；"
        f"Workers 免费版额度约每天 {FREE_DAILY_REQUESTS:,} 次。",
    )
    if load[5] > FREE_DAILY_REQUESTS * 0.3:
        log("RESULT", "[提示] 订阅条数偏多：建议设置 MAX_PUBLISH_TOTAL（如 20–30），并在客户端关闭整份订阅的自动测速。")

    data_path, html_path, nodes_path = write_outputs(data, cfg, nodes_text, **({"expected_snapshot": expected_snapshot, "expected_evidence": expected_evidence} if pool_mode else {}))
    if cfg.history_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(cfg.history_file)), exist_ok=True)
            atomic_write_text(cfg.history_file, json.dumps({"version": 1, "nodes": history}, separators=(",", ":")))
        except OSError as exc:
            log("HISTORY", f"历史记录保存失败（{type(exc).__name__}），本轮订阅仍已生成")
    log("RESULT", f"可用节点 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
    log("WEBSITE", f"生成 {data_path}")
    log("WEBSITE", f"生成 {html_path}")
    log("WEBSITE", f"生成 {nodes_path}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
        parser.add_argument("--check-config", action="store_true", help="离线校验配置并显示单轮检测上限")
        main(check_config=parser.parse_args().check_config)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}")
