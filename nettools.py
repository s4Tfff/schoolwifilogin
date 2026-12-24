"""NAT 映射类型简测与网络质量检测：使用公共 STUN/测速节点，无需自建服务器。"""
import concurrent.futures
import ipaddress
import os
import socket
import statistics
import struct
import time
import urllib.error
import urllib.request

_MAGIC_COOKIE = 0x2112A442
STUN_SERVERS = [
    ("stun.miwifi.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun.nextcloud.com", 443),
]

_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36"
_SPEED_DOWN_URL = "https://speed.cloudflare.com/__down?bytes=%d"
_SPEED_UP_URL = "https://speed.cloudflare.com/__up"
SITE_TARGETS = [
    ("百度", "https://www.baidu.com/"),
    ("腾讯", "https://www.qq.com/"),
    ("淘宝", "https://www.taobao.com/"),
    ("哔哩哔哩", "https://www.bilibili.com/"),
    ("知乎", "https://www.zhihu.com/"),
    ("京东", "https://www.jd.com/"),
]
GAME_TARGETS = [
    ("英雄联盟", "lol.qq.com", 443),
    ("王者荣耀", "pvp.qq.com", 443),
    ("WeGame", "www.wegame.com.cn", 443),
    ("网易游戏", "game.163.com", 443),
    ("米哈游", "www.mihoyo.com", 443),
    ("Steam", "store.steampowered.com", 443),
    ("Epic", "store.epicgames.com", 443),
]


def _resolve(host, port):
    for item in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM):
        return item[4][0]
    raise OSError("无法解析 %s" % host)


def _route_local_ip(server_ip, port):
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect((server_ip, port))
            return probe.getsockname()[0]
        finally:
            probe.close()
    except Exception:
        return ""


def _stun_query(sock, server_ip, port, timeout=1.6):
    tid = os.urandom(12)
    request = struct.pack(">HHI", 0x0001, 0, _MAGIC_COOKIE) + tid
    sock.sendto(request, (server_ip, port))
    deadline = time.time() + timeout
    while True:
        remain = deadline - time.time()
        if remain <= 0:
            return None
        sock.settimeout(remain)
        try:
            data, _addr = sock.recvfrom(2048)
        except socket.timeout:
            return None
        except OSError:
            return None
        if len(data) < 20:
            continue
        msg_type, length, cookie = struct.unpack(">HHI", data[:8])
        if msg_type != 0x0101 or cookie != _MAGIC_COOKIE or data[8:20] != tid:
            continue
        offset = 20
        end = min(len(data), 20 + length)
        while offset + 4 <= end:
            attr_type, attr_len = struct.unpack(">HH", data[offset:offset + 4])
            value = data[offset + 4:offset + 4 + attr_len]
            offset += 4 + attr_len + ((4 - attr_len % 4) % 4)
            if attr_type == 0x0020 and len(value) >= 8 and value[1] == 0x01:
                xport = struct.unpack(">H", value[2:4])[0] ^ (_MAGIC_COOKIE >> 16)
                addr_int = struct.unpack(">I", value[4:8])[0] ^ _MAGIC_COOKIE
                return socket.inet_ntoa(struct.pack(">I", addr_int)), xport
            if attr_type == 0x0001 and len(value) >= 8 and value[1] == 0x01:
                port_num = struct.unpack(">H", value[2:4])[0]
                return socket.inet_ntoa(value[4:8]), port_num
    return None


def detect_nat(log=None, timeout=1.6):
    """返回 NAT 映射简测结果；使用同一本地端口查询多个公共 STUN 服务器。"""
    def _log(msg):
        if log:
            try:
                log(msg)
            except Exception:
                pass

    mappings = []
    errors = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", 0))
        for host, port in STUN_SERVERS:
            try:
                server_ip = _resolve(host, port)
                local_ip = _route_local_ip(server_ip, port)
                _log("正在查询 STUN 服务器 %s(%s):%d..." % (host, server_ip, port))
                result = _stun_query(sock, server_ip, port, timeout=timeout)
            except Exception as exc:
                errors.append("%s: %s" % (host, exc))
                continue
            if result is None:
                errors.append("%s: 无响应或被拦截" % host)
                continue
            public_ip, public_port = result
            mappings.append({
                "server": host, "public_ip": public_ip,
                "public_port": public_port, "local_ip": local_ip,
            })
            _log("  %s → %s:%d" % (host, public_ip, public_port))
    finally:
        sock.close()

    if not mappings:
        return {
            "ok": False,
            "kind": "检测失败",
            "detail": "无法连接公共 STUN 服务器，可能未联网、UDP 被限制或服务器不可达。",
            "errors": errors,
            "mappings": [],
        }

    ports = {m["public_port"] for m in mappings}
    public_ips = {m["public_ip"] for m in mappings}
    local_ip = mappings[0]["local_ip"]
    public_ip = mappings[0]["public_ip"]
    public_port = mappings[0]["public_port"]

    if len(mappings) >= 2 and len(ports) > 1:
        kind = "对称 NAT"
        detail = (
            "同一本地端口访问不同 STUN 服务器时，公网映射端口不同（地址相关映射）。"
            "此类 NAT 对 P2P 穿透较不友好。"
        )
    elif local_ip and public_ip == local_ip:
        try:
            no_nat = not ipaddress.ip_address(public_ip).is_private
        except ValueError:
            no_nat = False
        if no_nat:
            kind = "无 NAT（公网直连）"
            detail = "本地出口地址与 STUN 观察到的公网地址相同。"
        else:
            kind = "非对称 NAT（锥形映射）"
            detail = "同一本地端口查询得到相同公网映射端口。" if len(ports) == 1 else "多个映射端口。"
    elif len(mappings) >= 2:
        kind = "非对称 NAT（锥形映射）"
        detail = (
            "同一本地端口访问不同 STUN 服务器时，公网映射端口保持一致，映射较稳定。"
            "注意：这只能判断映射是否对称，无法区分 Full Cone / Restricted / Port-Restricted，"
            "过滤行为需要专用 RFC 5780 服务器测试。"
        )
    else:
        kind = "未知（样本不足）"
        detail = "仅收到 1 个 STUN 响应，无法判断映射是否对称；可稍后重试。"

    return {
        "ok": True,
        "kind": kind,
        "detail": detail,
        "public_ip": public_ip,
        "public_port": public_port,
        "local_ip": local_ip,
        "public_ips": sorted(public_ips),
        "mapping_count": len(mappings),
        "mappings": mappings,
        "errors": errors,
    }


def _site_latency(name, url, timeout=5.0):
    start = time.perf_counter()
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": _USER_AGENT,
            "Cache-Control": "no-cache",
            "Accept-Encoding": "identity",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
        ms = (time.perf_counter() - start) * 1000
        return {"name": name, "ok": True, "ms": round(ms, 1), "status": status}
    except urllib.error.HTTPError as exc:
        ms = (time.perf_counter() - start) * 1000
        return {"name": name, "ok": True, "ms": round(ms, 1), "status": exc.code}
    except Exception as exc:
        return {"name": name, "ok": False, "error": str(exc)[:120]}


def _game_latency(name, host, port, samples=3, timeout=2.0):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        infos.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
        infos = infos[:4]
    except Exception as exc:
        return {"name": name, "ok": False, "error": "DNS 失败：%s" % str(exc)[:100]}

    times = []
    last_error = "连接失败"
    for _ in range(samples):
        connected = False
        for family, socktype, proto, _canonname, sockaddr in infos:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            start = time.perf_counter()
            try:
                sock.connect(sockaddr)
                times.append((time.perf_counter() - start) * 1000)
                connected = True
                break
            except Exception as exc:
                last_error = str(exc)[:120]
            finally:
                sock.close()
        if not connected:
            break
    if not times:
        return {"name": name, "ok": False, "error": last_error}
    ms = statistics.median(times)
    return {
        "name": name,
        "ok": True,
        "ms": round(ms, 1),
        "min_ms": round(min(times), 1),
        "samples": len(times),
    }


def _speed_download(total_bytes, timeout=30.0):
    request = urllib.request.Request(
        _SPEED_DOWN_URL % total_bytes,
        headers={
            "User-Agent": _USER_AGENT,
            "Cache-Control": "no-cache",
            "Accept-Encoding": "identity",
        },
    )
    start = time.perf_counter()
    received = 0
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            received += len(chunk)
    elapsed = max(time.perf_counter() - start, 1e-6)
    if received <= 0:
        raise OSError("测速节点返回空数据")
    return received, elapsed, received * 8 / elapsed / 1_000_000


def _speed_upload(total_bytes, timeout=30.0):
    payload = os.urandom(total_bytes)
    request = urllib.request.Request(
        _SPEED_UP_URL,
        data=payload,
        method="POST",
        headers={
            "User-Agent": _USER_AGENT,
            "Content-Type": "application/octet-stream",
        },
    )
    start = time.perf_counter()
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        resp.read()
    elapsed = max(time.perf_counter() - start, 1e-6)
    return total_bytes, elapsed, total_bytes * 8 / elapsed / 1_000_000


def _speed_test(download_bytes, upload_bytes, timeout=30.0):
    result = {
        "ok": False,
        "download_mbps": None,
        "upload_mbps": None,
        "download_bytes": 0,
        "upload_bytes": 0,
        "errors": [],
    }
    try:
        got, elapsed, mbps = _speed_download(download_bytes, timeout=timeout)
        result["download_bytes"] = got
        result["download_seconds"] = round(elapsed, 3)
        result["download_mbps"] = round(mbps, 1)
    except Exception as exc:
        result["errors"].append("下载测速失败：%s" % str(exc)[:120])
    try:
        sent, elapsed, mbps = _speed_upload(upload_bytes, timeout=timeout)
        result["upload_bytes"] = sent
        result["upload_seconds"] = round(elapsed, 3)
        result["upload_mbps"] = round(mbps, 1)
    except Exception as exc:
        result["errors"].append("上传测速失败：%s" % str(exc)[:120])
    result["ok"] = result["download_mbps"] is not None or result["upload_mbps"] is not None
    return result


def detect_quality(log=None, download_bytes=8_000_000, upload_bytes=2_000_000):
    """检测网络质量：主流网站延迟、游戏服务 TCP 延迟、下载/上传测速。"""
    def _log(msg):
        if log:
            try:
                log(msg)
            except Exception:
                pass

    _log("正在测试主流网站与游戏服务延迟...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=13) as pool:
        site_futures = [
            pool.submit(_site_latency, name, url) for name, url in SITE_TARGETS
        ]
        game_futures = [
            pool.submit(_game_latency, name, host, port) for name, host, port in GAME_TARGETS
        ]
        sites = [future.result() for future in site_futures]
        games = [future.result() for future in game_futures]

    _log("正在测速（下载约 %.0f MB，上传约 %.0f MB）..." % (
        download_bytes / 1_000_000, upload_bytes / 1_000_000,
    ))
    speed = _speed_test(download_bytes, upload_bytes)
    ok = bool(speed.get("ok") or any(s.get("ok") for s in sites) or any(g.get("ok") for g in games))
    return {
        "ok": ok,
        "speed": speed,
        "sites": sites,
        "games": games,
    }

