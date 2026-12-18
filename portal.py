"""校园网网页认证门户探测与登录（纯标准库，离线本机运行）。"""
import http.client
import json
import re
import shlex
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from html.parser import HTMLParser

import spa_portal

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
TIMEOUT = 6

# 联网检测探针：(地址, 期望状态码, 期望包含的关键字)
DNS_PROBES = [
    ("http://connect.rom.miui.com/generate_204", 204, ""),
    ("http://www.msftconnecttest.com/connecttest.txt", 200, "Microsoft Connect Test"),
    ("http://captive.apple.com/hotspot-detect.html", 200, "Success"),
]
# DNS 不可用时的纯 IP 探针，用于从门户重定向中提取门户地址
IP_PROBES = ["http://1.1.1.1/", "http://223.5.5.5/", "http://114.114.114.114/"]


@dataclass
class LoginResult:
    ok: bool
    message: str
    online: bool = False
    discovered_portal: str = ""
    service: str = ""


def decode_body(data: bytes) -> str:
    for enc in ("utf-8", "gbk", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="ignore")


def http_request(url, method="GET", body=None, headers=None, timeout=TIMEOUT):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("无效地址: %s" % url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = urllib.parse.quote(parts.path or "/", safe="/%:@!$&'()*+,;=~")
    if parts.query:
        path += "?" + urllib.parse.quote(parts.query, safe="=&%/:@!$()*+,;?~'")
    hdrs = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "close",
    }
    if headers:
        hdrs.update(headers)
    if isinstance(body, str):
        body = body.encode("utf-8")
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(
            parts.hostname, port, timeout=timeout,
            context=ssl._create_unverified_context(),
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read(1024 * 512)
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


_JS_REDIRECT_RES = [
    re.compile(r"""(?:window\.|top\.|self\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""", re.I),
    re.compile(r"""location\.replace\s*\(\s*['"]([^'"]+)['"]""", re.I),
    re.compile(
        r"""<meta[^>]+http-equiv\s*=\s*['"]?refresh['"]?[^>]*content\s*=\s*['"][^'"]*url\s*=\s*([^'">\s]+)""",
        re.I,
    ),
    re.compile(
        r"""<meta[^>]+content\s*=\s*['"][^'"]*url\s*=\s*([^'">\s]+)['"][^>]*http-equiv\s*=\s*['"]?refresh""",
        re.I,
    ),
]


def extract_redirect_from_html(text):
    for rx in _JS_REDIRECT_RES:
        m = rx.search(text)
        if m:
            url = m.group(1).strip()
            if url and not url.lower().startswith(("javascript:", "#")):
                return url
    return None


def _collect_candidate(base_url, status, hdrs, text, cands):
    loc = hdrs.get("location")
    if loc:
        cand = urllib.parse.urljoin(base_url, loc)
    else:
        ext = extract_redirect_from_html(text)
        cand = urllib.parse.urljoin(base_url, ext) if ext else base_url
    if cand not in cands:
        cands.append(cand)


def check_online(log=None):
    """返回 (是否在线, 候选门户地址列表)。未联网时会尽量从劫持响应中提取门户地址。"""
    cands = []
    responded = 0
    for url, code, keyword in DNS_PROBES:
        try:
            status, hdrs, data = http_request(url, timeout=5)
        except Exception:
            continue
        responded += 1
        text = decode_body(data)
        if status == code and (not keyword or keyword.lower() in text.lower()):
            return True, []
        _collect_candidate(url, status, hdrs, text, cands)
    if responded:
        return False, cands
    for url in IP_PROBES:
        try:
            status, hdrs, data = http_request(url, timeout=5)
        except Exception:
            continue
        text = decode_body(data)
        _collect_candidate(url, status, hdrs, text, cands)
        break
    return False, cands


def fetch_page(url, log, max_hops=6):
    """抓取门户页面，自动跟随 HTTP 重定向和页面内的 JS/meta 跳转。"""
    current = url
    text = ""
    for _ in range(max_hops):
        status, hdrs, data = http_request(current, timeout=TIMEOUT)
        loc = hdrs.get("location")
        if status in (301, 302, 303, 307, 308) and loc:
            current = urllib.parse.urljoin(current, loc)
            continue
        text = decode_body(data)
        low = text.lower()
        has_password = ('type="password"' in low) or ("type='password'" in low)
        if not has_password:
            ext = extract_redirect_from_html(text)
            if ext:
                nxt = urllib.parse.urljoin(current, ext)
                if nxt != current:
                    current = nxt
                    continue
        return current, text
    return current, text


class _FormCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
        elif self._cur is not None and tag == "input":
            self._cur["inputs"].append({
                "name": a.get("name", ""),
                "type": (a.get("type") or "text").lower(),
                "value": a.get("value", ""),
                "id": a.get("id", ""),
                "checked": "checked" in a,
            })
        elif self._cur is not None and tag == "button":
            self._cur["inputs"].append({
                "name": a.get("name", ""),
                "type": (a.get("type") or "submit").lower(),
                "value": a.get("value", ""),
                "id": a.get("id", ""),
                "checked": False,
            })

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None

    def finalize(self):
        try:
            self.close()
        except Exception:
            pass
        if self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


_USER_HINT = re.compile(r"(user|account|acc|name|login|stu|num|学号|账号|帐号|用户名|工号|phone|mobile|tel)", re.I)
_PASS_HINT = re.compile(r"(pass|pwd|密码)", re.I)
_TEXT_TYPES = ("text", "email", "tel", "number", "search", "")


def _pick_fields(form):
    inputs = [i for i in form["inputs"] if i["name"]]
    pw = None
    for i in inputs:
        if i["type"] == "password":
            pw = i
            break
    if pw is None:
        for i in inputs:
            if i["type"] in _TEXT_TYPES and _PASS_HINT.search(i["name"]):
                pw = i
                break
    if pw is None:
        return None
    pw_idx = inputs.index(pw)
    user = None
    for i in inputs[:pw_idx]:
        if i["type"] in _TEXT_TYPES and (_USER_HINT.search(i["name"]) or _USER_HINT.search(i.get("id", ""))):
            user = i
            break
    if user is None:
        before = [i for i in inputs[:pw_idx] if i["type"] in _TEXT_TYPES]
        if before:
            user = before[-1]
    if user is None:
        for i in inputs:
            if i is not pw and i["type"] in _TEXT_TYPES and (
                _USER_HINT.search(i["name"]) or _USER_HINT.search(i.get("id", ""))
            ):
                user = i
                break
    if user is None:
        return None
    return user, pw


def generic_form_login(page_url, page_html, username, password, log):
    parser = _FormCollector()
    try:
        parser.feed(page_html)
    except Exception:
        pass
    parser.finalize()
    best = None
    for form in parser.forms:
        picked = _pick_fields(form)
        if picked:
            best = (form, picked)
            break
    if not best:
        log("未能从门户页面解析出登录表单（可能是 JS 动态渲染的页面）")
        return False
    form, (user_f, pw_f) = best
    data = {}
    for i in form["inputs"]:
        n, t = i["name"], i["type"]
        if not n or i is user_f or i is pw_f:
            continue
        if t in _TEXT_TYPES or t in ("hidden", "submit", "button"):
            if n not in data or i["value"]:
                data[n] = i["value"]
        elif t in ("checkbox", "radio"):
            if i["checked"]:
                data[n] = i["value"] or "on"
    data[user_f["name"]] = username
    data[pw_f["name"]] = password
    parts = urllib.parse.urlsplit(page_url)
    action = urllib.parse.urljoin(page_url, form["action"]) if form["action"] else page_url
    method = "POST" if form["method"] == "post" else "GET"
    encoded = urllib.parse.urlencode(data)
    headers = {
        "Referer": page_url,
        "Origin": "%s://%s" % (parts.scheme, parts.netloc),
        "Content-Type": "application/x-www-form-urlencoded",
    }
    log("提交门户登录表单: %s %s（账号字段=%s，密码字段=%s）" % (method, action, user_f["name"], pw_f["name"]))
    if method == "POST":
        status, hdrs, body = http_request(action, "POST", encoded, headers)
    else:
        sep = "&" if urllib.parse.urlsplit(action).query else "?"
        status, hdrs, body = http_request(action + sep + encoded, "GET", None, headers)
    snippet = re.sub(r"\s+", " ", decode_body(body)).strip()[:200]
    log("门户响应 [%s]: %s" % (status, snippet))
    return True


def _looks_like_ruijie(url, page_text):
    u = url.lower()
    if "eportal" in u or "interface.do" in u:
        return True
    if "wlanuserip" in u and "wlanacname" in u:
        return True
    t = page_text.lower()
    return "eportal" in t and "interface.do" in t


def _ruijie_submit(base, portal_url, query, username, password, service):
    form = {
        "userId": username,
        "password": password,
        "service": service,
        "queryString": query,
        "operatorPwd": "",
        "operatorUserId": "",
        "validcode": "",
        "passwordEncrypt": "false",
    }
    headers = {
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Referer": portal_url,
        "Origin": base,
    }
    status, hdrs, data = http_request(
        base + "/eportal/InterFace.do?method=login", "POST",
        urllib.parse.urlencode(form), headers,
    )
    text = decode_body(data)
    try:
        j = json.loads(text)
        if not isinstance(j, dict):
            j = None
    except Exception:
        j = None
    return status, text, j


def ruijie_login(portal_url, username, password, log):
    parts = urllib.parse.urlsplit(portal_url)
    query = parts.query
    base = "%s://%s" % (parts.scheme or "http", parts.netloc)
    log("识别为锐捷 ePortal 门户，提交登录请求...")
    status, text, j = _ruijie_submit(base, portal_url, query, username, password, "")
    log("门户响应 [%s]: %s" % (status, re.sub(r"\s+", " ", text).strip()[:200]))
    if isinstance(j, dict) and str(j.get("result", "")).lower() == "success":
        return True, str(j.get("message") or "登录成功")
    service = ""
    try:
        status2, hdrs2, data2 = http_request(
            base + "/eportal/InterFace.do?method=pageInfo", "POST",
            urllib.parse.urlencode({"queryString": query}),
            {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8", "Referer": portal_url},
        )
        j2 = json.loads(decode_body(data2))
        if isinstance(j2, dict):
            service = str(j2.get("service") or "")
    except Exception:
        pass
    if service:
        log("获取到 service=%s，重试登录..." % service)
        status, text, j = _ruijie_submit(base, portal_url, query, username, password, service)
        log("门户响应 [%s]: %s" % (status, re.sub(r"\s+", " ", text).strip()[:200]))
        if isinstance(j, dict) and str(j.get("result", "")).lower() == "success":
            return True, str(j.get("message") or "登录成功")
    msg = ""
    if isinstance(j, dict):
        msg = str(j.get("message") or j.get("result") or "")
    return False, msg or "门户返回失败"


_VALUE_OPTS = {
    "-h": "header", "--header": "header",
    "-x": "method", "--request": "method",
    "-d": "data", "--data": "data", "--data-raw": "data", "--data-binary": "data",
    "--data-ascii": "data", "--data-urlencode": "data",
    "-b": "cookie", "--cookie": "cookie",
    "-a": "ua", "--user-agent": "ua",
    "-e": "referer", "--referer": "referer",
    "--url": "url",
    "-u": "skip", "--user": "skip",
    "-m": "skip", "--max-time": "skip", "--connect-timeout": "skip",
    "-o": "skip", "--output": "skip",
    "-x": "skip", "--proxy": "skip", "--proxy-user": "skip",
    "-f": "skip", "--form": "skip", "-w": "skip", "--write-out": "skip",
}


def parse_curl(cmd):
    """解析浏览器“复制为 cURL”的内容，返回 url/method/headers/body。"""
    text = (cmd or "").strip()
    if not text:
        raise ValueError("内容为空")
    text = re.sub(r"^\s*(\$|>|C:\\[^>]*>)\s*", "", text)
    text = text.replace("\\\r\n", " ").replace("\\\n", " ")
    text = text.replace("^\r\n", " ").replace("^\n", " ")
    try:
        tokens = shlex.split(text, posix=True)
    except ValueError as exc:
        raise ValueError("无法解析 cURL 文本：%s" % exc)
    if not tokens:
        raise ValueError("内容为空")
    if not tokens[0].lower().startswith("curl"):
        tokens = ["curl"] + tokens
    method = None
    headers = {}
    body_parts = []
    url = None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low in _VALUE_OPTS:
            if i + 1 >= len(tokens):
                break
            val = tokens[i + 1]
            i += 2
            kind = _VALUE_OPTS[low]
            if kind == "header":
                if ":" in val:
                    k, v = val.split(":", 1)
                    headers[k.strip()] = v.strip()
            elif kind == "method":
                method = val.upper()
            elif kind == "data":
                body_parts.append(val)
            elif kind == "cookie":
                if "=" in val:
                    headers["Cookie"] = val
            elif kind == "ua":
                headers["User-Agent"] = val
            elif kind == "referer":
                headers["Referer"] = val
            elif kind == "url":
                url = val
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if url is None:
            url = tok
        i += 1
    if not url:
        raise ValueError("未在 cURL 中找到请求地址")
    if not method:
        method = "POST" if body_parts else "GET"
    headers.setdefault("User-Agent", UA)
    return {"url": url, "method": method, "headers": headers, "body": "&".join(body_parts)}


def apply_placeholders(template, username, password, portal_url=""):
    enc = urllib.parse.quote_plus
    mapping = {
        "{password}": password,
        "{password_enc}": enc(password),
        "{username}": username,
        "{username_enc}": enc(username),
        "{portal_url}": portal_url,
        "{portal_url_enc}": enc(portal_url),
    }
    out = template
    for k, v in mapping.items():
        out = out.replace(k, v)
    return out


def custom_login(cfg, log):
    username = cfg.get("username", "")
    password = cfg.get("password", "")
    parsed = parse_curl(cfg.get("custom_curl", ""))
    url = apply_placeholders(parsed["url"], username, password)
    headers = {k: apply_placeholders(v, username, password) for k, v in parsed["headers"].items()}
    body = apply_placeholders(parsed["body"], username, password)
    log("发送自定义登录请求: %s %s" % (parsed["method"], url.split("?")[0]))
    status, hdrs, data = http_request(url, parsed["method"], body or None, headers)
    snippet = re.sub(r"\s+", " ", decode_body(data)).strip()[:200]
    log("响应 [%s]: %s" % (status, snippet))
    return snippet


def _verify(log, what, discovered="", service=""):
    log("等待 2 秒后验证网络状态...")
    time.sleep(2)
    for _ in range(3):
        online, _ = check_online()
        if online:
            log("登录成功，网络已连通")
            return LoginResult(True, "登录成功", online=True, discovered_portal=discovered, service=service)
        time.sleep(2)
    log("已提交%s，但网络仍显示未连通" % what)
    return LoginResult(
        False, "已提交请求但网络仍未连通，请查看日志", online=False, discovered_portal=discovered, service=service,
    )


def perform_login(cfg, log):
    username = (cfg.get("username") or "").strip()
    password = cfg.get("password") or ""
    if not username or not password:
        return LoginResult(False, "请先填写账号和密码")

    log("正在检测网络连通性...")
    online, candidates = check_online()
    if online:
        log("网络已在线，无需登录")
        return LoginResult(True, "当前已在线", online=True)

    mode = cfg.get("mode", "auto")
    if mode == "custom":
        try:
            custom_login(cfg, log)
        except Exception as exc:
            log("自定义请求发送失败: %s" % exc)
            return LoginResult(False, "自定义请求发送失败: %s" % exc)
        return _verify(log, "自定义请求")

    cand_list = []
    manual = (cfg.get("portal_url") or "").strip()
    if manual:
        cand_list.append(manual)
    for c in candidates:
        if c not in cand_list:
            cand_list.append(c)
    last = cfg.get("last_portal") or ""
    if last and last not in cand_list:
        cand_list.append(last)
    if not cand_list:
        log("未发现认证门户：可能未连接校园网或当前无任何网络")
        return LoginResult(False, "未发现认证门户，请确认已连接校园网 Wi-Fi/网线")

    log("当前未联网，候选门户: %s" % cand_list[0])
    last_err = ""
    discovered = ""
    for pu in cand_list:
        try:
            final_url, page = fetch_page(pu, log)
        except Exception as exc:
            log("访问门户失败 %s: %s" % (pu, exc))
            last_err = str(exc)
            continue
        discovered = discovered or final_url
        if final_url != pu:
            log("门户最终地址: %s" % final_url)
        try:
            if spa_portal.looks_like_spa_portal(final_url, page):
                log("识别为学校统一认证（SPA）门户，开始全自动登录...")
                ok, msg, svc = spa_portal.spa_login(
                    final_url, page, username, password, log,
                    preferred_service=(cfg.get("service") or "").strip(),
                    last_service=cfg.get("last_service") or "",
                )
                if ok:
                    res = _verify(log, "登录请求", discovered, svc)
                    if res.ok:
                        res.message = "登录成功"
                    return res
                last_err = msg or "统一认证登录未成功"
                log("统一认证登录未成功: %s" % last_err)
                continue
            if _looks_like_ruijie(final_url, page):
                ok, msg = ruijie_login(final_url, username, password, log)
                if ok:
                    return _verify(log, "登录请求", discovered)
                last_err = msg
                log("锐捷门户登录未成功: %s" % msg)
            if page:
                attempted = generic_form_login(final_url, page, username, password, log)
                if attempted:
                    res = _verify(log, "登录表单", discovered)
                    if res.ok:
                        return res
                    last_err = res.message
        except Exception as exc:
            log("登录过程出错: %s" % exc)
            last_err = str(exc)
    log("自动登录未成功。请检查：1) 学号/密码是否正确；2) 是否已连接校园网 Wi-Fi 或网线。"
        "如仍失败，可先在浏览器中手动登录一次校园网，再回来点击“立即登录”。")
    return LoginResult(
        False, "自动登录未成功" + ("：" + last_err if last_err else ""),
        online=False, discovered_portal=discovered,
    )


def perform_logout(cfg, log):
    """退出校园网登录（仅支持南通职业大学统一认证 SPA 门户）。"""
    log("正在检测网络连通性...")
    online, _candidates = check_online()
    if not online:
        log("当前未联网，无需退出登录")
        return LoginResult(True, "当前未登录，无需退出", online=False)

    cand_list = []
    manual = (cfg.get("portal_url") or "").strip()
    last = cfg.get("last_portal") or ""
    for u in (manual, last, "https://nap.ntvu.edu.cn/"):
        if u and u not in cand_list:
            cand_list.append(u)

    last_err = ""
    for pu in cand_list:
        try:
            ok, msg = spa_portal.spa_logout(pu, log)
        except Exception as exc:
            log("退出登录失败 %s: %s" % (pu, exc))
            last_err = str(exc)
            continue
        if not ok:
            last_err = msg or "门户未返回成功"
            log("退出登录未成功：%s" % last_err)
            continue
        log("等待 2 秒后确认网络状态...")
        time.sleep(2)
        still_online, _ = check_online()
        if not still_online:
            log("已退出登录，网络已断开")
            return LoginResult(True, msg or "已退出登录", online=False)
        last_err = "门户返回已退出，但网络仍显示连通"
        log("门户返回已退出，但网络仍显示连通，尝试其他入口...")
    log("退出登录未成功：%s" % (last_err or "未知原因"))
    return LoginResult(
        False, "退出登录未成功" + ("：" + last_err if last_err else ""), online=True,
    )
