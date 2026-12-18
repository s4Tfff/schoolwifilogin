"""锐捷新版 SPA 门户 + 学校统一身份认证（CAS）自动登录适配。

适用于 nap.ntvu.edu.cn 这类门户：门户页为 Angular 单页应用，认证走
cas-sso → 学校统一身份认证（authserver）→ 返回 CAS 票据 → 门户选择运营商（服务）完成认证。
纯标准库实现：内置 AES-128-CBC（用于统一身份认证的密码加密）。
"""
import base64
import http.client
import json
import random
import re
import ssl
import time
import urllib.parse

from http.cookies import SimpleCookie

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
TIMEOUT = 10

# ---------------- 纯 Python AES-128-CBC ----------------
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_RAND_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1)


def _expand_key(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        tmp = list(w[i - 1])
        if i % 4 == 0:
            tmp = [_SBOX[tmp[1]] ^ _RCON[i // 4 - 1], _SBOX[tmp[2]], _SBOX[tmp[3]], _SBOX[tmp[0]]]
        w.append([w[i - 4][j] ^ tmp[j] for j in range(4)])
    return [sum(w[r * 4:(r + 1) * 4], []) for r in range(11)]


def _encrypt_block(block, rks):
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, 10):
        s = [_SBOX[b] for b in s]
        s = [s[((c + row) % 4) * 4 + row] for c in range(4) for row in range(4)]
        out = [0] * 16
        for c in range(4):
            a = s[c * 4:c * 4 + 4]
            t = a[0] ^ a[1] ^ a[2] ^ a[3]
            out[c * 4 + 0] = a[0] ^ t ^ _xtime(a[0] ^ a[1])
            out[c * 4 + 1] = a[1] ^ t ^ _xtime(a[1] ^ a[2])
            out[c * 4 + 2] = a[2] ^ t ^ _xtime(a[2] ^ a[3])
            out[c * 4 + 3] = a[3] ^ t ^ _xtime(a[3] ^ a[0])
        s = [out[i] ^ rks[r][i] for i in range(16)]
    s = [_SBOX[b] for b in s]
    s = [s[((c + row) % 4) * 4 + row] for c in range(4) for row in range(4)]
    return bytes(s[i] ^ rks[10][i] for i in range(16))


def _aes_cbc_encrypt(plaintext, key, iv):
    pad = 16 - len(plaintext) % 16
    data = plaintext + bytes([pad]) * pad
    rks = _expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        enc = _encrypt_block(blk, rks)
        out += enc
        prev = enc
    return bytes(out)


def _rand_str(n):
    return "".join(random.choice(_RAND_CHARS) for _ in range(n))


def encrypt_auth_password(password, salt):
    """统一身份认证（金智 authserver）密码加密：AES-CBC，key=salt，iv=随机 16 位，明文=随机 64 位+密码。"""
    salt = (salt or "").strip()
    if not salt:
        return password
    plain = (_rand_str(64) + password).encode("utf-8")
    iv = _rand_str(16).encode("ascii")
    ct = _aes_cbc_encrypt(plain, salt.encode("ascii"), iv)
    return base64.b64encode(ct).decode("ascii")


# ---------------- 带 Cookie 的 HTTP 会话 ----------------
def _quote_url(url):
    parts = urllib.parse.urlsplit(url)
    path = urllib.parse.quote(parts.path or "/", safe="/%:@!$&'()*+,;=~")
    if parts.query:
        path += "?" + urllib.parse.quote(parts.query, safe="=&%/:@!$()*+,;?~'")
    return parts, path


class PortalSession:
    def __init__(self, log=None):
        self.cookies = {}
        self.log = log or (lambda msg: None)

    def _store_cookies(self, host, headers):
        for k, v in headers:
            if k.lower() != "set-cookie":
                continue
            try:
                sc = SimpleCookie()
                sc.load(v)
                jar = self.cookies.setdefault(host, {})
                for name, morsel in sc.items():
                    if morsel["max-age"] == "0" or not morsel.value:
                        jar.pop(name, None)
                    else:
                        jar[name] = morsel.value
            except Exception:
                pair = v.split(";", 1)[0]
                if "=" in pair:
                    name, val = pair.split("=", 1)
                    self.cookies.setdefault(host, {})[name.strip()] = val.strip()

    def cookie_header(self, host):
        return "; ".join("%s=%s" % (k, v) for k, v in self.cookies.get(host, {}).items())

    def request(self, method, url, body=None, headers=None, follow=True, max_hops=10):
        cur = url
        cur_method = method.upper()
        cur_body = body
        cur_headers = dict(headers or {})
        history = []
        for _ in range(max_hops + 1):
            parts, path = _quote_url(cur)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("无效地址: %s" % cur)
            host = parts.hostname.lower()
            port = parts.port or (443 if parts.scheme == "https" else 80)
            hdrs = {
                "User-Agent": UA,
                "Accept": "application/json, text/plain, */*",
                "Accept-Language": "zh-CN,zh;q=0.9",
                "Connection": "close",
            }
            hdrs.update(cur_headers)
            ck = self.cookie_header(host)
            if ck:
                hdrs["Cookie"] = ck
            payload = cur_body
            if isinstance(payload, str):
                payload = payload.encode("utf-8")
            if parts.scheme == "https":
                conn = http.client.HTTPSConnection(
                    parts.hostname, port, timeout=TIMEOUT,
                    context=ssl._create_unverified_context(),
                )
            else:
                conn = http.client.HTTPConnection(parts.hostname, port, timeout=TIMEOUT)
            try:
                conn.request(cur_method, path, body=payload, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read(1024 * 1024)
                raw_headers = resp.getheaders()
                status = resp.status
            finally:
                conn.close()
            self._store_cookies(host, raw_headers)
            hdict = {k.lower(): v for k, v in raw_headers}
            history.append((cur_method, status, cur))
            loc = hdict.get("location")
            if follow and status in (301, 302, 303, 307, 308) and loc:
                cur = urllib.parse.urljoin(cur, loc)
                if status in (301, 302, 303):
                    cur_method = "GET"
                    cur_body = None
                    cur_headers = {k: v for k, v in cur_headers.items()
                                   if k.lower() not in ("content-type", "content-length", "origin", "isportal")}
                continue
            return status, hdict, data, cur, history
        return 0, {}, b"", cur, history

    def get(self, url, headers=None, follow=True):
        return self.request("GET", url, headers=headers, follow=follow)

    def post(self, url, body, headers=None, follow=True):
        return self.request("POST", url, body=body, headers=headers, follow=follow)


def _decode(data):
    for enc in ("utf-8", "gbk", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="ignore")


def _json_or_none(data):
    try:
        j = json.loads(_decode(data))
        return j if isinstance(j, dict) else None
    except Exception:
        return None


def _html_text(html, limit=160):
    text = re.sub(r"<script[\s\S]*?</script>", " ", html, flags=re.I)
    text = re.sub(r"<style[\s\S]*?</style>", " ", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


# ---------------- 门户识别 ----------------
def looks_like_spa_portal(url, page_html=""):
    low = (url or "").lower()
    if "/portal/portal-main" in low or "/cas-sso/" in low:
        return True
    if "nap.ntvu.edu.cn" in low:
        return True
    text = page_html or ""
    if "__PLATFORM_SSO__" in text or "portal-main" in text:
        return True
    return False


# ---------------- 具体流程 ----------------
_JSON_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "zh-CN,zh;q=0.9",
    "Content-Type": "application/json;charset=UTF-8",
    "isPortal": "true",
}
_SERVICE_PREFERENCE = ("CUCC", "CTCC", "CMCC", "PUBLIC")


def _open_portal(sess, portal_url, log):
    """打开门户入口，拿到带 sessionId 的 portal-main 地址和参数。"""
    parts = urllib.parse.urlsplit(portal_url)
    q = dict(urllib.parse.parse_qsl(parts.query))
    base = "%s://%s" % (parts.scheme or "https", parts.netloc)
    q_user_ip = q.get("userIp") or q.get("wlanuserip") or ""
    q_mac = q.get("userMac") or q.get("mac") or ""
    q_nas = q.get("nasIp") or q.get("nasip") or ""
    q_ssid = q.get("ssid") or ""
    q_ac = q.get("wlanacname") or "NAS"
    if q_user_ip:
        idx = base + "/eportal/index.jsp?" + urllib.parse.urlencode({
            "wlanuserip": q_user_ip, "wlanacname": q_ac, "ssid": q_ssid, "nasip": q_nas,
            "mac": q_mac, "t": "wireless-v2-plain",
            "url": "http://www.msftconnecttest.com/connecttest.txt",
        })
        status, hdrs, data, final, hist = sess.get(idx, headers={"Accept": "text/html,application/xhtml+xml,*/*"})
        log("门户入口跳转: HTTP %s" % status)
    else:
        status, hdrs, data, final, hist = sess.get(
            portal_url, headers={"Accept": "text/html,application/xhtml+xml,*/*"},
        )
        log("门户入口访问: HTTP %s" % status)
    fq = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(final).query))
    sid = fq.get("sessionId") or q.get("sessionId") or ""
    if not sid and not fq and not q:
        # 部分场景下 portal-main 需要直接访问
        pass
    info = {
        "base": "%s://%s" % (urllib.parse.urlsplit(final).scheme or "https", urllib.parse.urlsplit(final).netloc),
        "portal_main": final if "/portal/portal-main" in final else "",
        "sessionId": sid,
        "userIp": fq.get("userIp") or q_user_ip,
        "userMac": fq.get("userMac") or q_mac,
        "nasIp": fq.get("nasIp") or q_nas,
        "ssid": fq.get("ssid") or q_ssid,
        "customPageId": fq.get("customPageId") or q.get("customPageId") or "4",
    }
    if not info["sessionId"]:
        raise RuntimeError("未能从门户地址中取得 sessionId")
    return info


def _api_headers(info, referer=""):
    h = dict(_JSON_HEADERS)
    h["Origin"] = info["base"]
    h["Referer"] = referer or info.get("portal_main") or (info["base"] + "/")
    return h


def _get_current_node(sess, info, log):
    url = info["base"] + "/eportal/workFlow/getCurrentNode"
    body = json.dumps({"sessionId": info["sessionId"], "flowKey": "portal_auth"})
    status, hdrs, data, final, hist = sess.post(url, body, _api_headers(info), follow=False)
    j = _json_or_none(data)
    if not j or j.get("code") != 200:
        return None, _html_text(_decode(data), 120) or ("HTTP %s" % status)
    d = j.get("data") or {}
    return d, ""


def _hidden_value(html, elem_id):
    m = re.search(r'id=["\']' + re.escape(elem_id) + r'["\'][^>]*value=["\']([^"\']*)["\']', html, re.I)
    if m:
        return m.group(1)
    m = re.search(r'value=["\']([^"\']*)["\'][^>]*id=["\']' + re.escape(elem_id) + r'["\']', html, re.I)
    return m.group(1) if m else ""


def _extract_login_error(html):
    m = re.search(r'id=["\']showErrorTip["\'][^>]*>([\s\S]{0,200}?)</', html, re.I)
    if m:
        txt = re.sub(r"<[^>]+>", "", m.group(1))
        txt = re.sub(r"\s+", " ", txt).strip()
        if txt:
            return txt
    for kw in ("用户名或密码错误", "密码错误", "账号或密码", "用户不存在", "已被锁定", "验证码"):
        if kw in html:
            return kw
    return ""


def _authserver_login(sess, info, username, password, log):
    """返回 (成功与否, 错误信息)。成功后会话 Cookie 已可用于门户。"""
    base = info["base"]
    params = {
        "flowSessionId": info["sessionId"],
        "customPageId": info["customPageId"],
        "preview": "false",
        "appType": "normal",
        "language": "zh-CN",
        "showIdentitySwitch": "true",
        "timer": str(int(time.time() * 1000)),
        "nasIp": info["nasIp"],
        "userIp": info["userIp"],
        "ssid": info["ssid"],
        "userMac": info["userMac"],
    }
    sso_url = base + "/cas-sso/login?" + urllib.parse.urlencode(params)
    status, hdrs, data, final, hist = sess.get(
        sso_url, headers={"Accept": "text/html,application/xhtml+xml,*/*"}, follow=True,
    )
    sso_html = _decode(data)
    log("进入统一认证入口: HTTP %s" % status)

    client_name = "adapter"
    m = re.search(r'"current-login-type"[^>]*>([^<]+)<', sso_html)
    if m and m.group(1).strip():
        client_name = m.group(1).strip()
    red_url = base + "/cas-sso/clientredirect?" + urllib.parse.urlencode({
        "client_name": client_name, "accept-language": "zh-CN",
    })
    status, hdrs, data, final, hist = sess.get(
        red_url, headers={"Accept": "text/html,application/xhtml+xml,*/*", "Referer": sso_url}, follow=False,
    )
    loc = hdrs.get("location")
    if not loc:
        return False, "统一认证入口未返回认证地址（HTTP %s）" % status
    auth_url = urllib.parse.urljoin(red_url, loc)

    status, hdrs, data, final, hist = sess.get(
        auth_url, headers={"Accept": "text/html,application/xhtml+xml,*/*", "Referer": red_url},
    )
    auth_html = _decode(data)
    if "pwdFromId" not in auth_html and "pwdEncryptSalt" not in auth_html:
        # 统一认证已有登录态，直接回到门户
        if "authserver" not in final.lower():
            return True, ""
        return False, "未找到统一身份认证登录表单"

    need = re.search(r'var\s+needCaptcha\s*=\s*["\']?([^"\';]*)', auth_html)
    need_val = (need.group(1) if need else "").strip().lower()
    if need_val and need_val not in ("false", "0"):
        return False, "统一身份认证需要输入验证码，请先在浏览器手动登录一次后再试"

    salt = _hidden_value(auth_html, "pwdEncryptSalt")
    execution = _hidden_value(auth_html, "execution")
    lt = _hidden_value(auth_html, "lt")
    enc_pwd = encrypt_auth_password(password, salt)
    form = {
        "username": username,
        "password": enc_pwd,
        "captcha": "",
        "_eventId": "submit",
        "cllt": "userNameLogin",
        "dllt": "generalLogin",
        "lt": lt,
        "execution": execution,
    }
    ap = urllib.parse.urlsplit(auth_url)
    service = urllib.parse.parse_qs(ap.query).get("service", [""])[0]
    post_url = "%s://%s%s?service=%s" % (ap.scheme, ap.netloc, ap.path, urllib.parse.quote(service, safe=""))
    post_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "%s://%s" % (ap.scheme, ap.netloc),
        "Referer": auth_url,
        "Accept": "text/html,application/xhtml+xml,*/*",
        "Upgrade-Insecure-Requests": "1",
    }
    log("向学校统一身份认证提交账号密码...")
    status, hdrs, data, final, hist = sess.post(
        post_url, urllib.parse.urlencode(form), post_headers, follow=False,
    )
    loc = hdrs.get("location")
    if status in (301, 302, 303, 307, 308) and loc:
        nxt = urllib.parse.urljoin(post_url, loc)
        status2, hdrs2, data2, final2, hist2 = sess.get(
            nxt, headers={"Accept": "text/html,application/xhtml+xml,*/*", "Referer": post_url}, follow=True,
        )
        if "authserver" in final2.lower() and "pwdFromId" in _decode(data2):
            err = _extract_login_error(_decode(data2))
            return False, err or "统一身份认证登录失败，请检查学号和密码"
        log("统一身份认证已通过（HTTP %s）" % status2)
        return True, ""

    body_html = _decode(data)
    err = _extract_login_error(body_html)
    return False, err or "统一身份认证登录失败（HTTP %s），请检查学号和密码" % status


def _choose_service(sess, info, username, preferred, log):
    """认证通过后选择运营商/服务完成上网，返回 (成功与否, 消息, 使用的服务代码)。"""
    hdrs = _api_headers(info)
    body = json.dumps({"sessionId": info["sessionId"]})
    status, h, data, final, hist = sess.post(info["base"] + "/eportal/network/serviceSelection", body, hdrs, follow=False)
    j = _json_or_none(data)
    services = []
    if j and j.get("code") == 200 and isinstance(j.get("data"), list):
        for item in j["data"]:
            if isinstance(item, dict) and item.get("value"):
                services.append((str(item.get("value")), str(item.get("key") or item.get("value"))))
    if not services:
        node, err = _get_current_node(sess, info, log)
        if node and node.get("currentNodePath") == "finish":
            return True, "登录成功", ""
        return False, "门户未返回可用的运营商列表%s" % (("：" + err) if err else ""), ""

    available = {v: k for v, k in services}
    order = []
    for code in (preferred,):
        if code and code in available and code not in order:
            order.append(code)
    for code in _SERVICE_PREFERENCE:
        if code in available and code not in order:
            order.append(code)
    for v, _k in services:
        if v not in order:
            order.append(v)

    last_msg = ""
    for code in order:
        name = available.get(code, code)
        body = json.dumps({"sessionId": info["sessionId"], "service": code})
        status, h, data, final, hist = sess.post(info["base"] + "/eportal/network/serviceLogin", body, hdrs, follow=False)
        j = _json_or_none(data)
        if j and j.get("code") == 200:
            d = j.get("data") or {}
            if str(d.get("authResult", "")).lower() == "success":
                log("已选择运营商：%s" % name)
                return True, "登录成功", code
            msg = str(d.get("authMessage") or "").strip()
            last_msg = msg or ("%s 认证未通过" % name)
            log("运营商「%s」未通过：%s，尝试下一个..." % (name, last_msg))
        else:
            last_msg = (j or {}).get("message") or ("HTTP %s" % status)
            log("运营商「%s」请求失败：%s" % (name, last_msg))
    return False, last_msg or "所有运营商均认证失败", ""


def spa_login(portal_url, page_html, username, password, log, preferred_service="", last_service=""):
    """执行 SPA 门户全自动登录。返回 (ok, message, service_code)。"""
    sess = PortalSession(log)
    info = _open_portal(sess, portal_url, log)
    log("门户会话: sessionId=%s" % info["sessionId"])

    node, err = _get_current_node(sess, info, log)
    if node is None:
        log("读取门户流程失败：%s" % err)

    need_auth = True
    if node:
        path = str(node.get("currentNodePath") or "")
        log("当前门户流程节点：%s" % (path or "未知"))
        if path and path.lower() != "authenticate":
            need_auth = False

    if need_auth:
        ok, msg = _authserver_login(sess, info, username, password, log)
        if not ok:
            return False, msg, ""
    else:
        log("门户会话已通过身份认证，跳过账号密码步骤")

    pref = preferred_service or last_service
    return _choose_service(sess, info, username, pref, log)


def spa_logout(portal_url, log):
    """退出学校统一认证（SPA）门户的当前登录。返回 (ok, message)。"""
    parts = urllib.parse.urlsplit(portal_url or "")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False, "门户地址无效"
    entry = "%s://%s/" % (parts.scheme, parts.netloc)
    sess = PortalSession(log)
    try:
        info = _open_portal(sess, entry, log)
    except Exception as exc:
        return False, "打开门户失败：%s" % exc
    log("门户会话: sessionId=%s" % info["sessionId"])

    node, _err = _get_current_node(sess, info, log)
    if node is not None:
        path = str(node.get("currentNodePath") or "")
        if path:
            log("当前门户流程节点：%s" % path)
        if path and path.lower() != "finish":
            return True, "当前未登录，无需退出"

    body = json.dumps({"sessionId": info["sessionId"]})
    status, hdrs, data, final, hist = sess.post(
        info["base"] + "/eportal/network/offline", body, _api_headers(info), follow=False,
    )
    j = _json_or_none(data)
    if isinstance(j, dict) and j.get("code") == 200:
        log("门户已退出登录")
        return True, "已退出登录"
    msg = ""
    if isinstance(j, dict):
        d = j.get("data")
        if isinstance(d, dict):
            msg = str(d.get("message") or "").strip()
        if not msg:
            msg = str(j.get("message") or "").strip()
    if "已不在线" in msg:
        return True, "当前未登录，无需退出"
    return False, msg or _html_text(_decode(data), 120) or ("HTTP %s" % status)
