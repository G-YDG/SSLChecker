#!/usr/bin/env python
# coding: utf-8
"""SSL证书监控 - 宝塔面板插件后端"""

import base64
import concurrent.futures
import csv
import hashlib
import hmac
import io
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from volcengine_cdn import DEFAULT_REGION, VolcengineError, list_cdn_domains, verify_credentials


logger = logging.getLogger("ssl_checker")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

VALID_CRON_FIELD_RE = re.compile(r"^[0-9*/,-]+$")
SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SOURCE_TYPES = ("local_file", "volcengine_cdn")
DEFAULT_LOCAL_SOURCE_CONTENT = (
    "# 每行一个域名，以 # 开头的行为注释\n"
    "# 支持自定义端口: example.com:8443\n"
)


def _is_allowed_dingtalk_webhook(webhook: str) -> bool:
    """限制钉钉 Webhook 域名，避免 SSRF"""
    if not webhook:
        return False
    parsed = urllib.parse.urlparse(webhook)
    return parsed.scheme == "https" and parsed.netloc == "oapi.dingtalk.com"


@dataclass
class CertResult:
    """单个域名的证书检查结果"""

    domain: str
    hostname: str
    port: int
    issuer: Optional[str] = None
    subject: Optional[str] = None
    san_list: list = field(default_factory=list)
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    days_remaining: Optional[int] = None
    status: str = "未知"
    error: Optional[str] = None


def parse_domain(domain_str: str) -> Tuple[str, int]:
    """解析域名字符串，提取主机名和端口号（默认 443）"""
    if ":" in domain_str:
        parts = domain_str.rsplit(":", 1)
        try:
            port = int(parts[1])
            if 1 <= port <= 65535:
                return parts[0], port
        except ValueError:
            pass
    return domain_str, 443


def _normalize_domain_entry(domain_str: str) -> Tuple[str, str]:
    """校验并标准化单条域名配置"""
    value = (domain_str or "").strip()
    if not value or value.startswith("#"):
        return "", ""
    if any(ch.isspace() for ch in value):
        return "", "域名中不能包含空白字符"
    if "://" in value or "/" in value:
        return "", "请填写域名或域名:端口，不要包含协议或路径"
    if value.count(":") > 1:
        return "", "暂不支持 IPv6 地址，请使用域名或 域名:端口"
    if value.startswith(":"):
        return "", "域名不能为空"

    if ":" not in value:
        return value, ""

    hostname, port_text = value.rsplit(":", 1)
    if not hostname:
        return "", "域名不能为空"
    if not port_text.isdigit():
        return "", "端口必须为 1-65535 的数字"

    port = int(port_text)
    if port < 1 or port > 65535:
        return "", "端口必须为 1-65535 的数字"
    return "%s:%d" % (hostname, port), ""


def _parse_local_domains_content(content: str) -> Tuple[List[str], str]:
    """解析本地域名内容，返回去重后的域名列表"""
    domains: List[str] = []
    seen = set()

    for index, line in enumerate((content or "").splitlines(), 1):
        normalized, err = _normalize_domain_entry(line)
        if err:
            return [], "第 %d 行%s" % (index, err)
        if not normalized:
            continue
        key = normalized.lower()
        if key in seen:
            continue
        seen.add(key)
        domains.append(normalized)

    return domains, ""


def check_certificate(domain_str: str, timeout: int, warn_days: int) -> CertResult:
    """检查单个域名的 SSL 证书信息"""
    hostname, port = parse_domain(domain_str)
    result = CertResult(domain=domain_str, hostname=hostname, port=port)

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    raise ValueError("服务器未返回证书")
                _populate_result(result, cert, warn_days)

    except ssl.SSLCertVerificationError as e:
        result.status = "错误"
        result.error = "SSL 证书验证失败: %s" % str(e)
    except socket.timeout:
        result.status = "错误"
        result.error = "连接超时（%d秒）" % timeout
    except socket.gaierror as e:
        result.status = "错误"
        result.error = "DNS 解析失败: %s" % str(e)
    except ConnectionRefusedError:
        result.status = "错误"
        result.error = "连接被拒绝"
    except ConnectionResetError:
        result.status = "错误"
        result.error = "连接被远程主机重置"
    except OSError as e:
        result.status = "错误"
        result.error = "连接错误: %s" % str(e)
    except Exception:
        logger.exception("检查证书时发生未预期异常 domain=%s", domain_str)
        result.status = "错误"
        result.error = "检查失败，请稍后重试或检查网络状态"

    return result


def _populate_result(result: CertResult, cert: Dict[str, Any], warn_days: int) -> None:
    """从证书字典中提取信息并填充到结果对象"""
    now = datetime.now(timezone.utc)

    issuer_parts = {}
    for rdn in cert.get("issuer", ()):
        for attr_type, attr_value in rdn:
            issuer_parts[attr_type] = attr_value
    result.issuer = issuer_parts.get("organizationName", issuer_parts.get("commonName", "未知"))

    subject_parts = {}
    for rdn in cert.get("subject", ()):
        for attr_type, attr_value in rdn:
            subject_parts[attr_type] = attr_value
    result.subject = subject_parts.get("commonName", "N/A")

    san_entries = cert.get("subjectAltName", ())
    result.san_list = [value for san_type, value in san_entries if san_type == "DNS"]

    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    if not_before:
        result.valid_from = datetime.utcfromtimestamp(
            ssl.cert_time_to_seconds(not_before)
        ).replace(tzinfo=timezone.utc)
    if not_after:
        result.valid_until = datetime.utcfromtimestamp(
            ssl.cert_time_to_seconds(not_after)
        ).replace(tzinfo=timezone.utc)

    if result.valid_until:
        delta = result.valid_until - now
        result.days_remaining = delta.days
        if result.days_remaining < 0:
            result.status = "已过期"
        elif result.days_remaining <= warn_days:
            result.status = "即将过期"
        else:
            result.status = "有效"
    else:
        result.status = "未知"


def check_domains_concurrent(
    domains: List[str], timeout: int, warn_days: int, max_workers: int
) -> List[CertResult]:
    """使用线程池并发检查多个域名的证书"""
    results: List[CertResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_domain = {
            executor.submit(check_certificate, domain, timeout, warn_days): domain
            for domain in domains
        }
        for future in concurrent.futures.as_completed(future_to_domain):
            domain = future_to_domain[future]
            try:
                result = future.result()
            except Exception as e:
                hostname, port = parse_domain(domain)
                result = CertResult(
                    domain=domain,
                    hostname=hostname,
                    port=port,
                    status="错误",
                    error=str(e),
                )
            results.append(result)

    domain_order = {domain: index for index, domain in enumerate(domains)}
    results.sort(key=lambda item: domain_order.get(item.domain, len(domains)))
    return results


def _dingtalk_sign(secret: str) -> Tuple[str, str]:
    """生成钉钉机器人加签参数（HMAC-SHA256）"""
    timestamp = str(int(round(time.time() * 1000)))
    string_to_sign = "%s\n%s" % (timestamp, secret)
    hmac_code = hmac.new(
        secret.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).digest()
    sign = urllib.parse.quote_plus(base64.b64encode(hmac_code))
    return timestamp, sign


def build_dingtalk_message(results: List[CertResult]) -> Dict[str, Any]:
    """构建钉钉 Markdown 格式的告警消息"""
    total = len(results)
    attention = [r for r in results if r.status in ("即将过期", "已过期")]
    expiring = [r for r in attention if r.status == "即将过期"]
    expired = [r for r in attention if r.status == "已过期"]

    lines = ["## ⚠️ SSL 证书告警", ""]

    if expired:
        lines.append("### 🔴 已过期（%d 个）" % len(expired))
        lines.append("")
        for result in expired:
            expire_date = result.valid_until.strftime("%Y-%m-%d") if result.valid_until else "N/A"
            lines.append("- **%s**" % result.domain)
            lines.append("")
            lines.append("  到期: %s，已过期 **%d** 天" % (expire_date, abs(result.days_remaining)))
            lines.append("")

    if expiring:
        lines.append("### 🟡 即将过期（%d 个）" % len(expiring))
        lines.append("")
        for result in expiring:
            expire_date = result.valid_until.strftime("%Y-%m-%d") if result.valid_until else "N/A"
            lines.append("- **%s**" % result.domain)
            lines.append("")
            lines.append("  到期: %s，剩余 **%d** 天" % (expire_date, result.days_remaining))
            lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("共检查 %d 个域名 | %s" % (total, datetime.now().strftime("%Y-%m-%d %H:%M")))

    title = "SSL 证书告警 - %d 个域名需要关注" % len(attention)
    text = "\n".join(lines)
    return {"msgtype": "markdown", "markdown": {"title": title, "text": text}}


def send_dingtalk(webhook: str, secret: str, results: List[CertResult]) -> Tuple[bool, str]:
    """发送钉钉机器人通知，返回 (成功, 消息)"""
    if not _is_allowed_dingtalk_webhook(webhook):
        return False, "Webhook 地址不合法，仅支持钉钉官方机器人地址"
    if secret:
        timestamp, sign = _dingtalk_sign(secret)
        sep = "&" if "?" in webhook else "?"
        webhook = "%s%stimestamp=%s&sign=%s" % (webhook, sep, timestamp, sign)

    message = build_dingtalk_message(results)
    data = json.dumps(message).encode("utf-8")
    req = urllib.request.Request(
        webhook,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            if body.get("errcode") == 0:
                return True, "发送成功"
            return False, "钉钉返回错误: %s" % body.get("errmsg", str(body))
    except Exception as e:
        return False, "发送失败: %s" % str(e)


class ssl_checker_main:
    """SSL证书监控 - 宝塔面板插件"""

    __plugin_path = "/www/server/panel/plugin/ssl_checker"

    def __init__(self) -> None:
        self.config_file = os.path.join(self.__plugin_path, "config.json")
        self.domains_file = os.path.join(self.__plugin_path, "domains.txt")
        self.results_file = os.path.join(self.__plugin_path, "results.json")

    def _build_default_local_source(self) -> Dict[str, Any]:
        return {
            "id": "local_default",
            "name": "本地文件 1",
            "type": "local_file",
            "enabled": True,
            "config": {"content": DEFAULT_LOCAL_SOURCE_CONTENT},
        }

    def _load_config(self) -> Dict[str, Any]:
        """加载配置文件"""
        default_config = {
            "timeout": 10,
            "warn_days": 30,
            "max_workers": 10,
            "domain_sources": [self._build_default_local_source()],
            "dingtalk": {"enabled": False, "webhook": "", "secret": ""},
            "cron": {"enabled": False, "cron_expression": "0 */1 * * *"},
            "last_check_time": None,
        }
        try:
            with open(self.config_file, "r", encoding="utf-8") as file_obj:
                loaded = json.load(file_obj)
        except (FileNotFoundError, json.JSONDecodeError):
            return default_config

        if not isinstance(loaded, dict):
            return default_config

        config = dict(default_config)
        config["timeout"] = loaded.get("timeout", default_config["timeout"])
        config["warn_days"] = loaded.get("warn_days", default_config["warn_days"])
        config["max_workers"] = loaded.get("max_workers", default_config["max_workers"])
        config["last_check_time"] = loaded.get("last_check_time")

        config["dingtalk"] = dict(default_config["dingtalk"])
        config["dingtalk"].update(loaded.get("dingtalk") or {})
        config["cron"] = dict(default_config["cron"])
        config["cron"].update(loaded.get("cron") or {})

        loaded_sources = loaded.get("domain_sources")
        if isinstance(loaded_sources, list) and loaded_sources:
            config["domain_sources"] = loaded_sources

        return config

    def _save_config(self, config: Dict[str, Any]) -> None:
        """保存配置文件"""
        with open(self.config_file, "w", encoding="utf-8") as file_obj:
            json.dump(config, file_obj, ensure_ascii=False, indent=2)

    def _parse_bool(self, value: Any, default: bool = False) -> bool:
        if isinstance(value, bool):
            return value
        if value is None:
            return default
        text = str(value).strip().lower()
        if text in ("true", "1", "yes", "on"):
            return True
        if text in ("false", "0", "no", "off"):
            return False
        return default

    def _mask_secret(self, value: str, visible: int = 4) -> str:
        """脱敏敏感信息"""
        if not value:
            return ""
        if len(value) <= visible:
            return "*" * len(value)
        return value[:visible] + "***"

    def _clamp_int(self, value: Any, default: int, min_value: int, max_value: int) -> int:
        """将输入值限制在指定范围内"""
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return default
        return max(min_value, min(parsed, max_value))

    def _sanitize_source_for_output(self, source: Dict[str, Any], index: int) -> Optional[Dict[str, Any]]:
        source_type = source.get("type")
        if source_type not in SOURCE_TYPES:
            return None

        source_id = str(source.get("id") or "source_%d" % index)
        source_name = str(source.get("name") or "来源 %d" % index).strip() or "来源 %d" % index
        enabled = self._parse_bool(source.get("enabled"), True)
        raw_config = source.get("config") or {}

        if source_type == "local_file":
            content = raw_config.get("content", "")
            if not isinstance(content, str):
                content = ""
            domains, err = _parse_local_domains_content(content)
            return {
                "id": source_id,
                "name": source_name,
                "type": source_type,
                "enabled": enabled,
                "config": {
                    "content": content,
                    "domain_count": len(domains) if not err else 0,
                },
            }

        access_key = str(raw_config.get("access_key") or "")
        secret_key = str(raw_config.get("secret_key") or "")
        return {
            "id": source_id,
            "name": source_name,
            "type": source_type,
            "enabled": enabled,
            "config": {
                "access_key": access_key,
                "secret_key": "",
                "has_secret_key": bool(secret_key),
                "only_enabled": self._parse_bool(raw_config.get("only_enabled"), True),
            },
        }

    def _sanitize_config_for_output(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """返回给前端前整理配置"""
        sanitized = {
            "timeout": config.get("timeout", 10),
            "warn_days": config.get("warn_days", 30),
            "max_workers": config.get("max_workers", 10),
            "dingtalk": dict(config.get("dingtalk") or {}),
            "cron": dict(config.get("cron") or {}),
            "last_check_time": config.get("last_check_time"),
            "domain_sources": [],
        }

        for index, source in enumerate(config.get("domain_sources") or [], 1):
            if not isinstance(source, dict):
                continue
            sanitized_source = self._sanitize_source_for_output(source, index)
            if sanitized_source:
                sanitized["domain_sources"].append(sanitized_source)

        if not sanitized["domain_sources"]:
            sanitized["domain_sources"] = [self._build_default_local_source()]

        return sanitized

    def _make_source_id(self, source_id: str, index: int, seen_ids: set) -> str:
        candidate = source_id if SOURCE_ID_RE.match(source_id or "") else "source_%d" % index
        original = candidate
        suffix = 1
        while candidate in seen_ids:
            suffix += 1
            candidate = "%s_%d" % (original, suffix)
        seen_ids.add(candidate)
        return candidate

    def _normalize_domain_sources(
        self, raw_sources: Any, existing_sources: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], str]:
        if not isinstance(raw_sources, list):
            return [], "域名来源配置格式错误"
        if not raw_sources:
            return [], "请至少配置一个域名来源"

        existing_map = {}
        for source in existing_sources or []:
            if isinstance(source, dict):
                source_id = str(source.get("id") or "").strip()
                if source_id:
                    existing_map[source_id] = source

        normalized_sources: List[Dict[str, Any]] = []
        seen_ids = set()
        seen_names = set()

        for index, raw_source in enumerate(raw_sources, 1):
            if not isinstance(raw_source, dict):
                return [], "第 %d 个来源配置格式错误" % index

            source_type = raw_source.get("type")
            if source_type not in SOURCE_TYPES:
                return [], "第 %d 个来源类型不支持" % index

            source_name = str(raw_source.get("name") or "").strip()
            if not source_name:
                return [], "第 %d 个来源名称不能为空" % index
            if len(source_name) > 40:
                return [], "来源「%s」名称不能超过 40 个字符" % source_name
            name_key = source_name.lower()
            if name_key in seen_names:
                return [], "来源名称不能重复：%s" % source_name
            seen_names.add(name_key)

            raw_source_id = str(raw_source.get("id") or "").strip()
            source_id = self._make_source_id(raw_source_id, index, seen_ids)
            enabled = self._parse_bool(raw_source.get("enabled"), True)
            raw_config = raw_source.get("config") or {}
            if not isinstance(raw_config, dict):
                return [], "来源「%s」配置格式错误" % source_name

            if source_type == "local_file":
                content = raw_config.get("content", "")
                if not isinstance(content, str):
                    return [], "来源「%s」的本地文件内容格式错误" % source_name
                _, parse_error = _parse_local_domains_content(content)
                if parse_error:
                    return [], "来源「%s」%s" % (source_name, parse_error)
                normalized_config = {"content": content}
            else:
                existing_source = existing_map.get(raw_source_id) or existing_map.get(source_id) or {}
                existing_config = existing_source.get("config") or {}
                access_key = str(raw_config.get("access_key") or "").strip()
                secret_key = str(raw_config.get("secret_key") or "").strip()
                has_secret_key = self._parse_bool(raw_config.get("has_secret_key"), False)
                if secret_key == "***":
                    secret_key = ""
                if not secret_key and has_secret_key:
                    secret_key = str(existing_config.get("secret_key") or "")
                only_enabled = self._parse_bool(raw_config.get("only_enabled"), True)

                if not access_key:
                    return [], "来源「%s」的 AccessKey 不能为空" % source_name
                if not secret_key:
                    return [], "来源「%s」的 SecretKey 不能为空" % source_name

                normalized_config = {
                    "access_key": access_key,
                    "secret_key": secret_key,
                    "only_enabled": only_enabled,
                }

            normalized_sources.append(
                {
                    "id": source_id,
                    "name": source_name,
                    "type": source_type,
                    "enabled": enabled,
                    "config": normalized_config,
                }
            )

        return normalized_sources, ""

    def _get_first_local_source(self, config: Dict[str, Any]) -> Tuple[Optional[int], Optional[Dict[str, Any]]]:
        for index, source in enumerate(config.get("domain_sources") or []):
            if isinstance(source, dict) and source.get("type") == "local_file":
                return index, source
        return None, None

    def _load_domains(self) -> List[str]:
        """兼容旧接口：返回第一个本地来源的域名列表"""
        config = self._load_config()
        _, source = self._get_first_local_source(config)
        if not source:
            return []
        domains, _ = _parse_local_domains_content((source.get("config") or {}).get("content", ""))
        return domains

    def _resolve_local_source_domains(self, source: Dict[str, Any]) -> Tuple[List[str], str]:
        content = str((source.get("config") or {}).get("content") or "")
        return _parse_local_domains_content(content)

    def _get_domains_from_volcengine(
        self, source: Dict[str, Any], timeout: int
    ) -> Tuple[List[str], str]:
        source_name = source.get("name") or "火山引擎来源"
        volc_cfg = source.get("config") or {}
        access_key = str(volc_cfg.get("access_key") or "").strip()
        secret_key = str(volc_cfg.get("secret_key") or "").strip()
        only_enabled = self._parse_bool(volc_cfg.get("only_enabled"), True)

        if not access_key or not secret_key:
            return [], "的 AccessKey / SecretKey 未配置完整"

        try:
            domains = list_cdn_domains(
                access_key=access_key,
                secret_key=secret_key,
                region=DEFAULT_REGION,
                only_enabled=only_enabled,
                timeout=timeout,
            )
        except VolcengineError as exc:
            logger.warning(
                "拉取火山引擎 CDN 域名失败 source=%s ak=%s msg=%s",
                source_name,
                self._mask_secret(access_key),
                str(exc),
            )
            return [], "拉取失败: %s" % str(exc)
        except Exception:
            logger.exception("拉取火山引擎 CDN 域名异常 source=%s", source_name)
            return [], "拉取失败，请稍后重试或检查日志"

        return domains, ""

    def _resolve_domains(self, config: Dict[str, Any]) -> Tuple[List[str], str]:
        """聚合所有启用的域名来源并去重"""
        sources = [
            source
            for source in (config.get("domain_sources") or [])
            if isinstance(source, dict) and self._parse_bool(source.get("enabled"), True)
        ]
        if not sources:
            return [], "请至少启用一个域名来源"

        timeout = int(config.get("timeout", 10))
        aggregated: List[str] = []
        seen = set()
        errors: List[str] = []

        for source in sources:
            source_name = str(source.get("name") or "未命名来源")
            source_type = source.get("type")
            if source_type == "local_file":
                domains, err = self._resolve_local_source_domains(source)
            elif source_type == "volcengine_cdn":
                domains, err = self._get_domains_from_volcengine(source, timeout)
            else:
                domains, err = [], "类型不支持"

            if err:
                errors.append("来源「%s」%s" % (source_name, err))
                continue

            for domain in domains:
                key = domain.lower()
                if key in seen:
                    continue
                seen.add(key)
                aggregated.append(domain)

        if errors:
            return [], "；".join(errors)
        if not aggregated:
            return [], "未从任何启用的来源中获取到有效域名，请检查来源配置"
        return aggregated, ""

    def _result_to_dict(self, result: CertResult) -> Dict[str, Any]:
        """将 CertResult 转为可序列化的字典"""
        return {
            "domain": result.domain,
            "hostname": result.hostname,
            "port": result.port,
            "issuer": result.issuer or "",
            "subject": result.subject or "",
            "san_list": result.san_list,
            "valid_from": result.valid_from.strftime("%Y-%m-%d %H:%M:%S") if result.valid_from else "",
            "valid_until": result.valid_until.strftime("%Y-%m-%d %H:%M:%S") if result.valid_until else "",
            "days_remaining": result.days_remaining,
            "status": result.status,
            "error": result.error or "",
        }

    def _make_summary(self, results: List[CertResult]) -> Dict[str, Any]:
        """生成检查结果汇总"""
        return {
            "total": len(results),
            "valid": sum(1 for result in results if result.status == "有效"),
            "expiring": sum(1 for result in results if result.status == "即将过期"),
            "expired": sum(1 for result in results if result.status == "已过期"),
            "error": sum(1 for result in results if result.status == "错误"),
            "check_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    def _get_saved_volcengine_source(self, config: Dict[str, Any], source_id: str) -> Dict[str, Any]:
        for source in config.get("domain_sources") or []:
            if not isinstance(source, dict):
                continue
            if source.get("id") == source_id and source.get("type") == "volcengine_cdn":
                return source
        return {}

    def _build_volcengine_config_from_request(
        self, get: Any, config: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], str]:
        source_id = str(getattr(get, "source_id", "") or "").strip()
        saved_source = self._get_saved_volcengine_source(config, source_id) if source_id else {}
        saved_config = saved_source.get("config") or {}

        access_key = getattr(get, "access_key", None)
        if access_key is None:
            access_key = saved_config.get("access_key", "")
        access_key = str(access_key or "").strip()

        secret_key = getattr(get, "secret_key", None)
        has_secret_key = self._parse_bool(getattr(get, "has_secret_key", None), False)
        if secret_key is None:
            secret_key = saved_config.get("secret_key", "")
        else:
            secret_key = str(secret_key or "").strip()
            if not secret_key and has_secret_key:
                secret_key = saved_config.get("secret_key", "")
            if secret_key == "***":
                secret_key = saved_config.get("secret_key", "")

        only_enabled = getattr(get, "only_enabled", None)
        if only_enabled is None:
            only_enabled = saved_config.get("only_enabled", True)
        only_enabled = self._parse_bool(only_enabled, True)

        if not access_key or not secret_key:
            return {}, "请先填写并保存火山引擎 AccessKey / SecretKey"

        return {
            "access_key": access_key,
            "secret_key": secret_key,
            "only_enabled": only_enabled,
        }, ""

    def GetConfig(self, get: Any) -> Dict[str, Any]:
        """获取插件配置"""
        config = self._load_config()
        return {"status": True, "msg": "success", "data": self._sanitize_config_for_output(config)}

    def SaveConfig(self, get: Any) -> Dict[str, Any]:
        """保存配置"""
        config = self._load_config()
        config["timeout"] = self._clamp_int(getattr(get, "timeout", 10), 10, 1, 60)
        config["warn_days"] = self._clamp_int(getattr(get, "warn_days", 30), 30, 1, 365)
        config["max_workers"] = self._clamp_int(getattr(get, "max_workers", 10), 10, 1, 50)

        if hasattr(get, "domain_sources_json"):
            raw_sources_text = getattr(get, "domain_sources_json", "")
            try:
                raw_sources = json.loads(raw_sources_text or "[]")
            except ValueError:
                return {"status": False, "msg": "域名来源配置不是合法的 JSON"}

            normalized_sources, error = self._normalize_domain_sources(
                raw_sources, config.get("domain_sources") or []
            )
            if error:
                return {"status": False, "msg": error}
            config["domain_sources"] = normalized_sources

        config["dingtalk"]["enabled"] = self._parse_bool(
            getattr(get, "dingtalk_enabled", config.get("dingtalk", {}).get("enabled", False)),
            False,
        )
        config["dingtalk"]["webhook"] = str(
            getattr(get, "dingtalk_webhook", config.get("dingtalk", {}).get("webhook", "")) or ""
        ).strip()
        config["dingtalk"]["secret"] = str(
            getattr(get, "dingtalk_secret", config.get("dingtalk", {}).get("secret", "")) or ""
        ).strip()

        self._save_config(config)
        return {"status": True, "msg": "配置已保存"}

    def GetDomains(self, get: Any) -> Dict[str, Any]:
        """兼容旧接口：获取第一个本地来源的内容"""
        config = self._load_config()
        _, source = self._get_first_local_source(config)
        content = DEFAULT_LOCAL_SOURCE_CONTENT
        if source:
            content = str((source.get("config") or {}).get("content") or DEFAULT_LOCAL_SOURCE_CONTENT)
        return {"status": True, "msg": "success", "data": {"content": content}}

    def SaveDomains(self, get: Any) -> Dict[str, Any]:
        """兼容旧接口：保存到第一个本地来源"""
        content = getattr(get, "content", "")
        if not isinstance(content, str):
            return {"status": False, "msg": "域名列表内容格式错误"}
        _, error = _parse_local_domains_content(content)
        if error:
            return {"status": False, "msg": error}

        config = self._load_config()
        index, source = self._get_first_local_source(config)
        if source is None:
            config["domain_sources"].append(self._build_default_local_source())
            index, source = self._get_first_local_source(config)
        source["config"] = {"content": content}
        config["domain_sources"][index] = source
        self._save_config(config)
        return {"status": True, "msg": "域名列表已保存"}

    def CheckAll(self, get: Any) -> Dict[str, Any]:
        """执行证书检查，缓存结果并返回"""
        config = self._load_config()
        domains, err = self._resolve_domains(config)
        if err:
            return {"status": False, "msg": err}

        results = check_domains_concurrent(
            domains,
            timeout=config.get("timeout", 10),
            warn_days=config.get("warn_days", 30),
            max_workers=config.get("max_workers", 10),
        )

        results_data = [self._result_to_dict(result) for result in results]
        summary = self._make_summary(results)
        cache = {"summary": summary, "results": results_data}
        with open(self.results_file, "w", encoding="utf-8") as file_obj:
            json.dump(cache, file_obj, ensure_ascii=False, indent=2)

        config["last_check_time"] = summary["check_time"]
        self._save_config(config)

        dt_cfg = config.get("dingtalk", {})
        if dt_cfg.get("enabled") and dt_cfg.get("webhook"):
            attention = [result for result in results if result.status in ("即将过期", "已过期")]
            if attention:
                send_dingtalk(dt_cfg["webhook"], dt_cfg.get("secret"), results)

        return {"status": True, "msg": "检查完成", "data": cache}

    def TestVolcengine(self, get: Any) -> Dict[str, Any]:
        """测试火山引擎 CDN 凭证"""
        config = self._load_config()
        volc_cfg, error = self._build_volcengine_config_from_request(get, config)
        if error:
            return {"status": False, "msg": error}

        ok, message, _ = verify_credentials(
            access_key=volc_cfg["access_key"],
            secret_key=volc_cfg["secret_key"],
            region=DEFAULT_REGION,
            timeout=int(config.get("timeout", 10)),
        )
        return {"status": ok, "msg": message}

    def GetResults(self, get: Any) -> Dict[str, Any]:
        """获取上次缓存的检查结果"""
        try:
            with open(self.results_file, "r", encoding="utf-8") as file_obj:
                cache = json.load(file_obj)
            return {"status": True, "msg": "success", "data": cache}
        except (FileNotFoundError, json.JSONDecodeError):
            return {"status": False, "msg": "暂无检查记录，请先点击「立即检查」"}

    def TestDingtalk(self, get: Any) -> Dict[str, Any]:
        """发送钉钉测试通知"""
        config = self._load_config()
        webhook = config["dingtalk"].get("webhook", "")
        secret = config["dingtalk"].get("secret", "")
        if not webhook:
            return {"status": False, "msg": "请先配置钉钉 Webhook 地址并保存"}
        if not _is_allowed_dingtalk_webhook(webhook):
            return {"status": False, "msg": "Webhook 地址不合法，仅支持钉钉官方机器人地址"}

        test_msg = {
            "msgtype": "markdown",
            "markdown": {
                "title": "SSL证书监控 - 测试通知",
                "text": "## SSL证书监控插件\n\n钉钉通知配置测试成功！\n\n---\n\n发送时间: %s"
                % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            },
        }

        url = webhook
        if secret:
            timestamp, sign = _dingtalk_sign(secret)
            sep = "&" if "?" in url else "?"
            url = "%s%stimestamp=%s&sign=%s" % (url, sep, timestamp, sign)

        data = json.dumps(test_msg).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                if body.get("errcode") == 0:
                    return {"status": True, "msg": "测试通知发送成功"}
                return {"status": False, "msg": "钉钉返回错误: %s" % body.get("errmsg", str(body))}
        except Exception as e:
            return {"status": False, "msg": "发送失败: %s" % str(e)}

    def SetCron(self, get: Any) -> Dict[str, Any]:
        """创建或删除定时检查任务"""
        import subprocess

        config = self._load_config()
        enabled = self._parse_bool(getattr(get, "enabled", "false"), False)
        cron_expression = str(getattr(get, "cron_expression", "0 */1 * * *") or "").strip()

        shell_cmd = "/www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/ssl_checker/ssl_checker_main.py cron_run"
        cron_marker = "# SSL_CHECKER_CRON"

        try:
            result = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
            old_cron = result.stdout if result.returncode == 0 else ""
        except Exception:
            old_cron = ""

        new_lines = [
            line for line in old_cron.split("\n") if line.strip() and cron_marker not in line
        ]

        if not enabled:
            new_cron = "\n".join(new_lines) + "\n" if new_lines else ""
            try:
                process = subprocess.Popen(["crontab", "-"], stdin=subprocess.PIPE, text=True)
                process.communicate(input=new_cron)
            except Exception:
                pass
            config["cron"]["enabled"] = False
            config["cron"]["cron_expression"] = cron_expression
            self._save_config(config)
            return {"status": True, "msg": "定时任务已关闭"}

        parts = cron_expression.split()
        if len(parts) != 5:
            return {"status": False, "msg": "Cron 表达式格式错误，需要 5 个字段（分 时 日 月 周）"}
        if any(not VALID_CRON_FIELD_RE.match(part) for part in parts):
            return {"status": False, "msg": "Cron 表达式仅支持数字、*、/、,、-"}

        cron_line = "%s %s %s" % (cron_expression, shell_cmd, cron_marker)
        new_lines.append(cron_line)
        new_cron = "\n".join(new_lines) + "\n"

        try:
            process = subprocess.Popen(["crontab", "-"], stdin=subprocess.PIPE, text=True)
            process.communicate(input=new_cron)
            if process.returncode != 0:
                return {"status": False, "msg": "写入 crontab 失败"}
        except Exception as e:
            return {"status": False, "msg": "创建定时任务失败: %s" % str(e)}

        config["cron"]["enabled"] = True
        config["cron"]["cron_expression"] = cron_expression
        self._save_config(config)
        return {"status": True, "msg": "定时任务已开启（%s）" % cron_expression}

    def CronRun(self, get: Any = None) -> None:
        """定时任务入口：检查所有域名 + 发送钉钉通知"""
        config = self._load_config()
        domains, err = self._resolve_domains(config)
        if err:
            logger.warning("定时检查跳过: %s", err)
            return

        results = check_domains_concurrent(
            domains,
            timeout=config.get("timeout", 10),
            warn_days=config.get("warn_days", 30),
            max_workers=config.get("max_workers", 10),
        )

        results_data = [self._result_to_dict(result) for result in results]
        summary = self._make_summary(results)
        cache = {"summary": summary, "results": results_data}
        with open(self.results_file, "w", encoding="utf-8") as file_obj:
            json.dump(cache, file_obj, ensure_ascii=False, indent=2)

        config["last_check_time"] = summary["check_time"]
        self._save_config(config)

        dt_cfg = config.get("dingtalk", {})
        if dt_cfg.get("enabled") and dt_cfg.get("webhook"):
            attention = [result for result in results if result.status in ("即将过期", "已过期")]
            if attention:
                send_dingtalk(dt_cfg["webhook"], dt_cfg.get("secret"), results)

    def ExportCsv(self, get: Any) -> Dict[str, Any]:
        """导出检查结果为 CSV 内容"""
        try:
            with open(self.results_file, "r", encoding="utf-8") as file_obj:
                cache = json.load(file_obj)
        except (FileNotFoundError, json.JSONDecodeError):
            return {"status": False, "msg": "暂无检查记录"}

        output = io.StringIO()
        fieldnames = [
            "domain",
            "issuer",
            "subject",
            "valid_from",
            "valid_until",
            "days_remaining",
            "status",
            "error",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for result in cache.get("results", []):
            writer.writerow(
                {
                    "domain": result["domain"],
                    "issuer": result["issuer"],
                    "subject": result["subject"],
                    "valid_from": result["valid_from"],
                    "valid_until": result["valid_until"],
                    "days_remaining": result["days_remaining"]
                    if result["days_remaining"] is not None
                    else "",
                    "status": result["status"],
                    "error": result["error"],
                }
            )

        return {"status": True, "msg": "success", "data": {"csv": output.getvalue()}}


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "cron_run":
        obj = ssl_checker_main()
        obj.CronRun()
