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
from typing import List, Optional

from volcengine_cdn import DEFAULT_REGION, VolcengineError, list_cdn_domains, verify_credentials


# =============== 核心证书检查逻辑（复用自 ssl_checker.py） ===============

logger = logging.getLogger("ssl_checker")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

VALID_CRON_FIELD_RE = re.compile(r"^[0-9*/,-]+$")


def _is_allowed_dingtalk_webhook(webhook):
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


def parse_domain(domain_str):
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


def check_certificate(domain_str, timeout, warn_days):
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
    except Exception as e:
        logger.exception("检查证书时发生未预期异常 domain=%s", domain_str)
        result.status = "错误"
        result.error = "检查失败，请稍后重试或检查网络状态"

    return result


def _populate_result(result, cert, warn_days):
    """从证书字典中提取信息并填充到结果对象"""
    now = datetime.now(timezone.utc)

    # 颁发者
    issuer_parts = {}
    for rdn in cert.get("issuer", ()):
        for attr_type, attr_value in rdn:
            issuer_parts[attr_type] = attr_value
    result.issuer = issuer_parts.get(
        "organizationName", issuer_parts.get("commonName", "未知")
    )

    # 证书主体 (CN)
    subject_parts = {}
    for rdn in cert.get("subject", ()):
        for attr_type, attr_value in rdn:
            subject_parts[attr_type] = attr_value
    result.subject = subject_parts.get("commonName", "N/A")

    # 主体备用名称 (SAN)
    san_entries = cert.get("subjectAltName", ())
    result.san_list = [value for san_type, value in san_entries if san_type == "DNS"]

    # 有效期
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

    # 计算剩余天数并判定状态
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


def check_domains_concurrent(domains, timeout, warn_days, max_workers):
    """使用线程池并发检查多个域名的证书"""
    results = []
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
                    domain=domain, hostname=hostname, port=port,
                    status="错误", error=str(e),
                )
            results.append(result)

    # 按原始输入顺序排序
    domain_order = {d: idx for idx, d in enumerate(domains)}
    results.sort(key=lambda r: domain_order.get(r.domain, len(domains)))
    return results


# =============== 钉钉通知 ===============

def _dingtalk_sign(secret):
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


def build_dingtalk_message(results):
    """构建钉钉 Markdown 格式的告警消息"""
    total = len(results)
    attention = [r for r in results if r.status in ("即将过期", "已过期")]
    expiring = [r for r in attention if r.status == "即将过期"]
    expired = [r for r in attention if r.status == "已过期"]

    lines = ["## ⚠️ SSL 证书告警", ""]

    if expired:
        lines.append("### 🔴 已过期（%d 个）" % len(expired))
        lines.append("")
        for r in expired:
            expire_date = r.valid_until.strftime("%Y-%m-%d") if r.valid_until else "N/A"
            lines.append("- **%s**" % r.domain)
            lines.append("")
            lines.append("  到期: %s，已过期 **%d** 天" % (expire_date, abs(r.days_remaining)))
            lines.append("")

    if expiring:
        lines.append("### 🟡 即将过期（%d 个）" % len(expiring))
        lines.append("")
        for r in expiring:
            expire_date = r.valid_until.strftime("%Y-%m-%d") if r.valid_until else "N/A"
            lines.append("- **%s**" % r.domain)
            lines.append("")
            lines.append("  到期: %s，剩余 **%d** 天" % (expire_date, r.days_remaining))
            lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("共检查 %d 个域名 | %s" % (total, datetime.now().strftime("%Y-%m-%d %H:%M")))

    title = "SSL 证书告警 - %d 个域名需要关注" % len(attention)
    text = "\n".join(lines)

    return {
        "msgtype": "markdown",
        "markdown": {"title": title, "text": text},
    }


def send_dingtalk(webhook, secret, results):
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
            else:
                return False, "钉钉返回错误: %s" % body.get("errmsg", str(body))
    except Exception as e:
        return False, "发送失败: %s" % str(e)


# =============== 宝塔插件类 ===============

class ssl_checker_main:
    """SSL证书监控 - 宝塔面板插件"""

    __plugin_path = "/www/server/panel/plugin/ssl_checker"

    def __init__(self):
        self.config_file = os.path.join(self.__plugin_path, "config.json")
        self.domains_file = os.path.join(self.__plugin_path, "domains.txt")
        self.results_file = os.path.join(self.__plugin_path, "results.json")

    # ---------- 内部辅助方法 ----------

    def _load_config(self):
        """加载配置文件"""
        default_config = {
            "timeout": 10,
            "warn_days": 30,
            "max_workers": 10,
            "domain_source": "local",
            "dingtalk": {"enabled": False, "webhook": "", "secret": ""},
            "cron": {"enabled": False, "cron_expression": "0 */1 * * *"},
            "volcengine": {
                "access_key": "",
                "secret_key": "",
                "region": DEFAULT_REGION,
                "only_enabled": True,
            },
            "last_check_time": None,
        }
        try:
            with open(self.config_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return default_config

        config = dict(default_config)
        config.update(loaded)
        config["dingtalk"] = dict(default_config["dingtalk"])
        config["dingtalk"].update(loaded.get("dingtalk") or {})
        config["cron"] = dict(default_config["cron"])
        config["cron"].update(loaded.get("cron") or {})
        config["volcengine"] = dict(default_config["volcengine"])
        config["volcengine"].update(loaded.get("volcengine") or {})
        return config

    def _save_config(self, config):
        """保存配置文件"""
        with open(self.config_file, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)

    def _mask_secret(self, value, visible=4):
        """脱敏敏感信息"""
        if not value:
            return ""
        if len(value) <= visible:
            return "*" * len(value)
        return value[:visible] + "***"

    def _sanitize_config_for_output(self, config):
        """返回给前端前整理配置"""
        sanitized = json.loads(json.dumps(config))
        volc_cfg = sanitized.get("volcengine", {})
        secret_key = volc_cfg.get("secret_key", "")
        volc_cfg["has_secret_key"] = bool(secret_key)
        return sanitized

    def _clamp_int(self, value, default, min_value, max_value):
        """将输入值限制在指定范围内"""
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return default
        return max(min_value, min(parsed, max_value))

    def _load_domains(self):
        """加载本地域名列表，自动去重"""
        domains = []
        try:
            with open(self.domains_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        domains.append(line)
        except FileNotFoundError:
            return []
        seen = set()
        unique = []
        for d in domains:
            key = d.lower()
            if key not in seen:
                seen.add(key)
                unique.append(d)
        return unique

    def _get_domains_from_volcengine(self, config):
        """从火山引擎 CDN 拉取域名列表"""
        volc_cfg = config.get("volcengine", {})
        access_key = volc_cfg.get("access_key", "").strip()
        secret_key = volc_cfg.get("secret_key", "").strip()
        region = volc_cfg.get("region", DEFAULT_REGION).strip() or DEFAULT_REGION
        only_enabled = bool(volc_cfg.get("only_enabled", True))

        if not access_key or not secret_key:
            return [], "请先配置火山引擎 AccessKey / SecretKey"

        try:
            domains = list_cdn_domains(
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                only_enabled=only_enabled,
                timeout=int(config.get("timeout", 10)),
            )
        except VolcengineError as e:
            logger.warning(
                "拉取火山引擎 CDN 域名失败 source=volcengine ak=%s msg=%s",
                self._mask_secret(access_key),
                str(e),
            )
            return [], str(e)
        except Exception:
            logger.exception("拉取火山引擎 CDN 域名异常")
            return [], "拉取火山引擎 CDN 域名失败，请稍后重试或检查日志"

        return domains, ""

    def _resolve_domains(self, config):
        """根据配置选择域名来源"""
        source = config.get("domain_source", "local")
        if source == "volcengine":
            domains, err = self._get_domains_from_volcengine(config)
            if err:
                return [], err
            if not domains:
                return [], "火山引擎 CDN 域名列表为空，请检查过滤条件或账号配置"
            return domains, ""

        domains = self._load_domains()
        if not domains:
            return [], "域名列表为空，请先在「域名管理」中添加域名"
        return domains, ""

    def _result_to_dict(self, r):
        """将 CertResult 转为可序列化的字典"""
        return {
            "domain": r.domain,
            "hostname": r.hostname,
            "port": r.port,
            "issuer": r.issuer or "",
            "subject": r.subject or "",
            "san_list": r.san_list,
            "valid_from": r.valid_from.strftime("%Y-%m-%d %H:%M:%S") if r.valid_from else "",
            "valid_until": r.valid_until.strftime("%Y-%m-%d %H:%M:%S") if r.valid_until else "",
            "days_remaining": r.days_remaining,
            "status": r.status,
            "error": r.error or "",
        }

    def _make_summary(self, results):
        """生成检查结果汇总"""
        return {
            "total": len(results),
            "valid": sum(1 for r in results if r.status == "有效"),
            "expiring": sum(1 for r in results if r.status == "即将过期"),
            "expired": sum(1 for r in results if r.status == "已过期"),
            "error": sum(1 for r in results if r.status == "错误"),
            "check_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    # ---------- 插件 API 方法 ----------

    def GetConfig(self, get):
        """获取插件配置"""
        config = self._load_config()
        return {"status": True, "msg": "success", "data": self._sanitize_config_for_output(config)}

    def SaveConfig(self, get):
        """保存配置"""
        config = self._load_config()
        config["timeout"] = self._clamp_int(getattr(get, "timeout", 10), 10, 1, 60)
        config["warn_days"] = self._clamp_int(getattr(get, "warn_days", 30), 30, 1, 365)
        config["max_workers"] = self._clamp_int(getattr(get, "max_workers", 10), 10, 1, 50)

        domain_source = getattr(get, "domain_source", config.get("domain_source", "local"))
        config["domain_source"] = domain_source if domain_source in ("local", "volcengine") else "local"
        config["dingtalk"]["enabled"] = getattr(get, "dingtalk_enabled", "false") == "true"
        config["dingtalk"]["webhook"] = getattr(get, "dingtalk_webhook", "")
        config["dingtalk"]["secret"] = getattr(get, "dingtalk_secret", "")

        volc_cfg = config.get("volcengine", {})
        incoming_ak = getattr(get, "vol_access_key", None)
        if incoming_ak is not None:
            incoming_ak = incoming_ak.strip()
            if incoming_ak and incoming_ak != "***":
                volc_cfg["access_key"] = incoming_ak
        incoming_sk = getattr(get, "vol_secret_key", None)
        if incoming_sk is not None:
            incoming_sk = incoming_sk.strip()
            if incoming_sk and incoming_sk != "***":
                volc_cfg["secret_key"] = incoming_sk
        incoming_region = getattr(get, "vol_region", None)
        if incoming_region is not None:
            volc_cfg["region"] = incoming_region.strip() or DEFAULT_REGION
        incoming_only_enabled = getattr(get, "vol_only_enabled", None)
        if incoming_only_enabled is not None:
            volc_cfg["only_enabled"] = incoming_only_enabled == "true"
        config["volcengine"] = volc_cfg

        self._save_config(config)
        return {"status": True, "msg": "配置已保存"}

    def GetDomains(self, get):
        """获取域名列表文件内容"""
        try:
            with open(self.domains_file, "r", encoding="utf-8") as f:
                content = f.read()
        except FileNotFoundError:
            content = "# SSL 证书检查 - 域名列表\n# 每行一个域名，以 # 开头的行为注释\n# 支持自定义端口: 域名:端口号\n"
        return {"status": True, "msg": "success", "data": {"content": content}}

    def SaveDomains(self, get):
        """保存域名列表"""
        content = getattr(get, "content", "")
        with open(self.domains_file, "w", encoding="utf-8") as f:
            f.write(content)
        return {"status": True, "msg": "域名列表已保存"}

    def CheckAll(self, get):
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

        results_data = [self._result_to_dict(r) for r in results]
        summary = self._make_summary(results)

        # 缓存结果
        cache = {"summary": summary, "results": results_data}
        with open(self.results_file, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)

        # 更新最后检查时间
        config["last_check_time"] = summary["check_time"]
        self._save_config(config)

        # 发送钉钉通知（即将过期或已过期时）
        dt_cfg = config.get("dingtalk", {})
        if dt_cfg.get("enabled") and dt_cfg.get("webhook"):
            attention = [r for r in results if r.status in ("即将过期", "已过期")]
            if attention:
                send_dingtalk(dt_cfg["webhook"], dt_cfg.get("secret"), results)

        return {"status": True, "msg": "检查完成", "data": cache}

    def TestVolcengine(self, get):
        """测试火山引擎 CDN 凭证"""
        config = self._load_config()
        volc_cfg = config.get("volcengine", {})
        access_key = getattr(get, "access_key", "").strip() or volc_cfg.get("access_key", "")
        secret_key = getattr(get, "secret_key", "").strip()
        if not secret_key or secret_key == "***":
            secret_key = volc_cfg.get("secret_key", "")
        region = getattr(get, "region", "").strip() or volc_cfg.get("region", DEFAULT_REGION)

        if not access_key or not secret_key:
            return {"status": False, "msg": "请先填写并保存火山引擎 AccessKey / SecretKey"}

        ok, message, _ = verify_credentials(
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            timeout=int(config.get("timeout", 10)),
        )
        return {"status": ok, "msg": message}

    def PreviewVolcengineDomains(self, get):
        """预览火山引擎 CDN 域名列表"""
        config = self._load_config()
        volc_cfg = config.get("volcengine", {})
        access_key = getattr(get, "access_key", "").strip() or volc_cfg.get("access_key", "")
        secret_key = getattr(get, "secret_key", "").strip()
        if not secret_key or secret_key == "***":
            secret_key = volc_cfg.get("secret_key", "")
        region = getattr(get, "region", "").strip() or volc_cfg.get("region", DEFAULT_REGION)
        only_enabled = getattr(get, "only_enabled", "true") == "true"

        if not access_key or not secret_key:
            return {"status": False, "msg": "请先填写并保存火山引擎 AccessKey / SecretKey"}

        try:
            domains = list_cdn_domains(
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                only_enabled=only_enabled,
                timeout=int(config.get("timeout", 10)),
            )
        except VolcengineError as e:
            return {"status": False, "msg": str(e)}
        except Exception:
            logger.exception("预览火山引擎 CDN 域名异常")
            return {"status": False, "msg": "预览失败，请稍后重试或检查日志"}

        return {
            "status": True,
            "msg": "success",
            "data": {"total": len(domains), "items": domains[:20]},
        }

    def GetResults(self, get):
        """获取上次缓存的检查结果"""
        try:
            with open(self.results_file, "r", encoding="utf-8") as f:
                cache = json.load(f)
            return {"status": True, "msg": "success", "data": cache}
        except (FileNotFoundError, json.JSONDecodeError):
            return {"status": False, "msg": "暂无检查记录，请先点击「立即检查」"}

    def TestDingtalk(self, get):
        """发送钉钉测试通知"""
        config = self._load_config()
        webhook = config["dingtalk"].get("webhook", "")
        secret = config["dingtalk"].get("secret", "")
        if not webhook:
            return {"status": False, "msg": "请先配置钉钉 Webhook 地址并保存"}
        if not _is_allowed_dingtalk_webhook(webhook):
            return {"status": False, "msg": "Webhook 地址不合法，仅支持钉钉官方机器人地址"}

        # 构建测试消息
        test_msg = {
            "msgtype": "markdown",
            "markdown": {
                "title": "SSL证书监控 - 测试通知",
                "text": "## SSL证书监控插件\n\n钉钉通知配置测试成功！\n\n---\n\n发送时间: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            },
        }

        url = webhook
        if secret:
            timestamp, sign = _dingtalk_sign(secret)
            sep = "&" if "?" in url else "?"
            url = "%s%stimestamp=%s&sign=%s" % (url, sep, timestamp, sign)

        data = json.dumps(test_msg).encode("utf-8")
        req = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                if body.get("errcode") == 0:
                    return {"status": True, "msg": "测试通知发送成功"}
                else:
                    return {"status": False, "msg": "钉钉返回错误: %s" % body.get("errmsg", str(body))}
        except Exception as e:
            return {"status": False, "msg": "发送失败: %s" % str(e)}

    def SetCron(self, get):
        """创建或删除定时检查任务"""
        import subprocess
        config = self._load_config()
        enabled = getattr(get, "enabled", "false") == "true"
        cron_expression = getattr(get, "cron_expression", "0 */1 * * *").strip()

        # 定时任务执行的脚本
        shell_cmd = "/www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/ssl_checker/ssl_checker_main.py cron_run"
        cron_marker = "# SSL_CHECKER_CRON"

        # 读取现有 crontab
        try:
            result = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
            old_cron = result.stdout if result.returncode == 0 else ""
        except Exception:
            old_cron = ""
        # 移除旧的本插件任务
        new_lines = [line for line in old_cron.split("\n") if line.strip() and cron_marker not in line]

        if not enabled:
            new_cron = "\n".join(new_lines) + "\n" if new_lines else ""
            try:
                p = subprocess.Popen(["crontab", "-"], stdin=subprocess.PIPE, text=True)
                p.communicate(input=new_cron)
            except Exception:
                pass
            config["cron"]["enabled"] = False
            config["cron"]["cron_expression"] = cron_expression
            self._save_config(config)
            return {"status": True, "msg": "定时任务已关闭"}

        # 验证 cron 表达式格式（5 个字段）
        parts = cron_expression.split()
        if len(parts) != 5:
            return {"status": False, "msg": "Cron 表达式格式错误，需要 5 个字段（分 时 日 月 周）"}
        if any((not VALID_CRON_FIELD_RE.match(part)) for part in parts):
            return {"status": False, "msg": "Cron 表达式仅支持数字、*、/、,、-"}

        # 添加新的定时任务
        cron_line = "%s %s %s" % (cron_expression, shell_cmd, cron_marker)
        new_lines.append(cron_line)
        new_cron = "\n".join(new_lines) + "\n"

        try:
            p = subprocess.Popen(["crontab", "-"], stdin=subprocess.PIPE, text=True)
            p.communicate(input=new_cron)
            if p.returncode != 0:
                return {"status": False, "msg": "写入 crontab 失败"}
        except Exception as e:
            return {"status": False, "msg": "创建定时任务失败: %s" % str(e)}

        config["cron"]["enabled"] = True
        config["cron"]["cron_expression"] = cron_expression
        self._save_config(config)
        return {"status": True, "msg": "定时任务已开启（%s）" % cron_expression}

    def CronRun(self, get=None):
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

        # 缓存结果
        results_data = [self._result_to_dict(r) for r in results]
        summary = self._make_summary(results)
        cache = {"summary": summary, "results": results_data}
        with open(self.results_file, "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False, indent=2)

        config["last_check_time"] = summary["check_time"]
        self._save_config(config)

        # 发送钉钉通知
        dt_cfg = config.get("dingtalk", {})
        if dt_cfg.get("enabled") and dt_cfg.get("webhook"):
            attention = [r for r in results if r.status in ("即将过期", "已过期")]
            if attention:
                send_dingtalk(dt_cfg["webhook"], dt_cfg.get("secret"), results)

    def ExportCsv(self, get):
        """导出检查结果为 CSV 内容"""
        try:
            with open(self.results_file, "r", encoding="utf-8") as f:
                cache = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {"status": False, "msg": "暂无检查记录"}

        output = io.StringIO()
        fieldnames = [
            "domain", "issuer", "subject", "valid_from", "valid_until",
            "days_remaining", "status", "error",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for r in cache.get("results", []):
            writer.writerow({
                "domain": r["domain"],
                "issuer": r["issuer"],
                "subject": r["subject"],
                "valid_from": r["valid_from"],
                "valid_until": r["valid_until"],
                "days_remaining": r["days_remaining"] if r["days_remaining"] is not None else "",
                "status": r["status"],
                "error": r["error"],
            })

        return {"status": True, "msg": "success", "data": {"csv": output.getvalue()}}


# =============== 命令行入口（供定时任务调用） ===============

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "cron_run":
        obj = ssl_checker_main()
        obj.CronRun()
