#!/usr/bin/env python
# coding: utf-8
"""火山引擎 CDN 客户端 - 仅依赖标准库

实现 Open API v4 签名规范（参考 https://www.volcengine.com/docs/6369/67269）
以及 CDN「ListCdnDomains」接口（参考 https://www.volcengine.com/docs/6454/75269）。
"""

import hashlib
import hmac
import json
import logging
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


logger = logging.getLogger("ssl_checker.volcengine")

SERVICE = "cdn"
HOST = "cdn.volcengineapi.com"
ENDPOINT = "https://cdn.volcengineapi.com"
VERSION = "2021-03-01"
DEFAULT_REGION = "cn-north-1"
ALGORITHM = "HMAC-SHA256"

# 最大分页循环次数，防御性上限
_MAX_PAGES = 100


class VolcengineError(Exception):
    """火山引擎 API 调用异常"""

    def __init__(self, code, message, http_status=0):
        # type: (str, str, int) -> None
        super(VolcengineError, self).__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status

    def __str__(self):
        return "[%s] %s" % (self.code, self.message)


# =============== 工具：签名派生 ===============

def _mask_ak(access_key):
    # type: (str) -> str
    """脱敏 AK，仅保留前 4 位"""
    if not access_key:
        return ""
    if len(access_key) <= 4:
        return "***"
    return access_key[:4] + "***"


def _hmac_sha256(key, content):
    # type: (bytes, str) -> bytes
    return hmac.new(key, content.encode("utf-8"), hashlib.sha256).digest()


def _sha256_hex(content):
    # type: (bytes) -> str
    return hashlib.sha256(content).hexdigest()


def _build_signing_key(secret_key, date, region, service):
    # type: (str, str, str, str) -> bytes
    """派生 kSigning：kDate -> kRegion -> kService -> kSigning"""
    k_date = _hmac_sha256(secret_key.encode("utf-8"), date)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "request")
    return k_signing


def _canonical_query(query):
    # type: (Dict[str, str]) -> str
    """按 key 排序并 URL 编码（safe='-_.~'）生成规范查询串"""
    if not query:
        return ""
    items = []
    for key in sorted(query.keys()):
        value = "" if query[key] is None else str(query[key])
        items.append(
            "%s=%s"
            % (
                urllib.parse.quote(str(key), safe="-_.~"),
                urllib.parse.quote(value, safe="-_.~"),
            )
        )
    return "&".join(items)


def _sign_request(method, query, body_bytes, access_key, secret_key, region):
    # type: (str, Dict[str, str], bytes, str, str, str) -> Dict[str, str]
    """对请求签名，返回完整的 HTTP headers"""
    now = datetime.now(timezone.utc)
    x_date = now.strftime("%Y%m%dT%H%M%SZ")
    short_date = x_date[:8]

    payload_hash = _sha256_hex(body_bytes)

    headers = {
        "Host": HOST,
        "X-Date": x_date,
        "X-Content-Sha256": payload_hash,
        "Content-Type": "application/x-www-form-urlencoded",
    }

    signed_headers_list = ["content-type", "host", "x-content-sha256", "x-date"]
    canonical_headers = "".join(
        "%s:%s\n" % (h, headers[_title_case(h)]) for h in signed_headers_list
    )
    signed_headers = ";".join(signed_headers_list)

    canonical_request = "\n".join(
        [
            method.upper(),
            "/",
            _canonical_query(query),
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = "%s/%s/%s/request" % (short_date, region, SERVICE)
    string_to_sign = "\n".join(
        [
            ALGORITHM,
            x_date,
            credential_scope,
            _sha256_hex(canonical_request.encode("utf-8")),
        ]
    )

    signing_key = _build_signing_key(secret_key, short_date, region, SERVICE)
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    authorization = "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        ALGORITHM,
        access_key,
        credential_scope,
        signed_headers,
        signature,
    )
    headers["Authorization"] = authorization
    return headers


def _title_case(header_name):
    # type: (str) -> str
    """将小写 header 名转换回 headers dict 中使用的原始大小写形式"""
    mapping = {
        "host": "Host",
        "x-date": "X-Date",
        "x-content-sha256": "X-Content-Sha256",
        "content-type": "Content-Type",
    }
    return mapping.get(header_name, header_name)


# =============== HTTP 请求 ===============

def _do_request(action, query, access_key, secret_key, region, timeout=10):
    # type: (str, Dict[str, str], str, str, str, int) -> Dict
    """发起一次 CDN Open API GET 请求并返回解析后的 JSON。

    非 2xx 或响应体中存在错误时抛出 VolcengineError。
    """
    full_query = dict(query or {})
    full_query["Action"] = action
    full_query["Version"] = VERSION

    body_bytes = b""
    headers = _sign_request("GET", full_query, body_bytes, access_key, secret_key, region)

    url = "%s/?%s" % (ENDPOINT, _canonical_query(full_query))
    req = urllib.request.Request(url, data=None, headers=headers, method="GET")

    logger.debug(
        "Volcengine API request action=%s ak=%s region=%s",
        action,
        _mask_ak(access_key),
        region,
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.getcode()
    except socket.timeout:
        raise VolcengineError("NetworkTimeout", "请求超时（%d秒）" % timeout)
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            raw = e.read()
        except Exception:
            raw = b""
        _raise_for_http_error(status, raw)
    except urllib.error.URLError:
        raise VolcengineError("NetworkError", "网络连接失败，请检查网络或稍后重试")
    except Exception:
        raise VolcengineError("NetworkError", "请求失败，请稍后重试")

    try:
        body = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError) as e:
        raise VolcengineError("InvalidResponse", "响应数据异常: %s" % str(e))

    # 火山引擎返回统一带 ResponseMetadata.Error
    meta = body.get("ResponseMetadata") or {}
    err = meta.get("Error")
    if err:
        code = err.get("Code") or err.get("CodeN") or "Unknown"
        message = err.get("Message") or "未知错误"
        _raise_for_api_error(code, message, status)

    if status >= 400:
        _raise_for_http_error(status, raw)

    return body


def _raise_for_http_error(status, raw):
    # type: (int, bytes) -> None
    """根据 HTTP 状态码抛出友好错误"""
    detail = ""
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
            err = (parsed.get("ResponseMetadata") or {}).get("Error") or {}
            if err:
                _raise_for_api_error(
                    err.get("Code") or "HTTPError",
                    err.get("Message") or "",
                    status,
                )
            detail = parsed.get("Message") or ""
        except VolcengineError:
            raise
        except Exception:
            pass

    if status in (401, 403):
        raise VolcengineError(
            "AuthFailed", "鉴权失败：请检查 AccessKey / SecretKey 是否正确", status
        )
    if status == 429:
        raise VolcengineError("FlowLimit", "调用频率超限，请稍后重试", status)
    raise VolcengineError(
        "HTTPError",
        "HTTP %d%s" % (status, ("：" + detail) if detail else ""),
        status,
    )


def _raise_for_api_error(code, message, status=0):
    # type: (str, str, int) -> None
    """根据火山引擎错误码抛出友好异常"""
    low = (code or "").lower()
    if "signature" in low or "accesskey" in low or "invalidcredential" in low:
        raise VolcengineError(code, "鉴权失败：请检查 AccessKey / SecretKey 是否正确", status)
    if "accessdenied" in low or "nopermission" in low or "unauthorized" in low:
        raise VolcengineError(code, "权限不足：当前 AccessKey 缺少 CDN 只读权限", status)
    if "flowlimit" in low or "ratelimit" in low or "throttl" in low:
        raise VolcengineError(code, "调用频率超限，请稍后重试", status)
    raise VolcengineError(code or "Unknown", message or "未知错误", status)


# =============== CDN 业务接口 ===============

def list_cdn_domains(
    access_key,
    secret_key,
    region=DEFAULT_REGION,
    only_enabled=True,
    timeout=10,
    page_size=100,
):
    # type: (str, str, str, bool, int, int) -> List[str]
    """分页拉取全量加速域名。

    only_enabled=True 时仅保留在线且启用状态的域名。
    返回裸域名列表（保持顺序、去重）。
    """
    if not access_key or not secret_key:
        raise VolcengineError("InvalidParameter", "AccessKey / SecretKey 不能为空")

    domains = []  # type: List[str]
    seen = set()
    page_num = 1
    page_size = max(1, min(page_size, 100))

    while page_num <= _MAX_PAGES:
        query = {"PageNum": str(page_num), "PageSize": str(page_size)}
        resp = _do_request(
            "ListCdnDomains",
            query,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            timeout=timeout,
        )

        result = resp.get("Result") or {}
        items = result.get("Data") or result.get("Domains") or []
        if not isinstance(items, list):
            raise VolcengineError("InvalidResponse", "响应数据异常：Data 字段格式错误")

        for item in items:
            domain, is_enabled = _extract_domain(item)
            if not domain:
                continue
            if only_enabled and not is_enabled:
                continue
            key = domain.lower()
            if key in seen:
                continue
            seen.add(key)
            domains.append(domain)

        total = _coerce_int(result.get("Total"))
        got = len(items)
        if got < page_size:
            break
        if total and page_num * page_size >= total:
            break
        page_num += 1

    if page_num > _MAX_PAGES:
        logger.warning("ListCdnDomains 分页达到上限 %d，返回结果可能不完整", _MAX_PAGES)

    return domains


def _extract_domain(item):
    # type: (Dict) -> Tuple[Optional[str], bool]
    """从返回条目中提取域名与是否启用标记。兼容字段大小写差异。"""
    if not isinstance(item, dict):
        return None, False
    domain = item.get("Domain") or item.get("domain") or item.get("Cname")
    status = (item.get("Status") or item.get("status") or "").lower()
    switch = item.get("ServiceStatus")
    if isinstance(switch, str):
        switch = switch.lower()

    # online/enabled 视为启用；其他（configuring/offline/disabled/deleted）视为未启用
    is_enabled = status in ("online", "enabled", "running") or switch in (
        "online",
        "enabled",
        True,
    )
    # 若返回没有任何状态字段，保守认为已启用
    if not status and switch is None:
        is_enabled = True
    return domain, bool(is_enabled)


def _coerce_int(value):
    # type: (object) -> int
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def verify_credentials(access_key, secret_key, region=DEFAULT_REGION, timeout=10):
    # type: (str, str, str, int) -> Tuple[bool, str, int]
    """校验 AK/SK 是否可用。返回 (ok, message, domain_count)。"""
    if not access_key or not secret_key:
        return False, "AccessKey / SecretKey 不能为空", 0
    try:
        resp = _do_request(
            "ListCdnDomains",
            {"PageNum": "1", "PageSize": "1"},
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            timeout=timeout,
        )
    except VolcengineError as e:
        logger.warning("verify_credentials failed ak=%s: %s", _mask_ak(access_key), e)
        return False, str(e), 0
    except Exception as e:
        logger.exception("verify_credentials unexpected error")
        return False, "验证失败: %s" % str(e), 0

    total = _coerce_int((resp.get("Result") or {}).get("Total"))
    return True, "验证成功，账号下共 %d 个加速域名" % total, total
