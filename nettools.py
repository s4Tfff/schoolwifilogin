"""NAT 映射类型简测：使用公共 STUN 服务器，无需自建服务器。"""
import ipaddress
import os
import socket
import struct
import time

_MAGIC_COOKIE = 0x2112A442
STUN_SERVERS = [
    ("stun.miwifi.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun.nextcloud.com", 443),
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
