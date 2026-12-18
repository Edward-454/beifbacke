#!/usr/bin/env python3


import argparse
import re
import csv as csvmod
import socket
import ssl
import struct
import sys
import time
import uuid
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

SSTP_PATH = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
PPP_LCP = 0xC021
PPP_PAP = 0xC023
PPP_IPCP = 0x8021
PPP_IPV4 = 0x0021
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class SstpError(Exception):
    pass


# --------------------------------------------------------------------------
# 报文构造
# --------------------------------------------------------------------------

def checksum(data):
    """Internet 校验和(IPv4 首部 / TCP 伪首部共用)。"""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def sstp_data(ppp):
    """SSTP 数据报文: 4 字节头 + FF 03 + PPP 帧。"""
    size = 6 + len(ppp)
    return bytes([0x10, 0x00, ((size >> 8) & 0x0F) | 0x80, size & 0xFF, 0xFF, 0x03]) + ppp


def sstp_control(message_type, attributes=()):
    """SSTP 控制报文: 4 字节头 + 消息类型 + 属性数 + 属性列表。"""
    body = b""
    for attr_id, data in attributes:
        body += bytes([0, attr_id]) + struct.pack(">H", 4 + len(data)) + data
    size = 8 + len(body)
    return (
        bytes([0x10, 0x01])
        + struct.pack(">H", size | 0x8000)
        + struct.pack(">HH", message_type, len(attributes))
        + body
    )


def ppp_frame(protocol, code, ident, options=()):
    """PPP 控制帧(带 code/id/长度的标准 PPP 头)。"""
    body = b""
    for opt_type, data in options:
        body += bytes([opt_type, 2 + len(data)]) + data
    return (
        struct.pack(">H", protocol)
        + bytes([code, ident])
        + struct.pack(">H", 4 + len(body))
        + body
    )


def pap_frame(ident, user, password):
    """PPP PAP Authenticate-Request。"""
    u = user.encode()
    p = password.encode()
    return (
        struct.pack(">H", PPP_PAP)
        + bytes([1, ident])
        + struct.pack(">H", 6 + len(u) + len(p))
        + bytes([len(u)])
        + u
        + bytes([len(p)])
        + p
    )


def find_option(payload, opt_type):
    """在 PPP 选项区里找指定类型的选项, 返回其数据。"""
    i = 0
    while i + 2 <= len(payload):
        t, length = payload[i], payload[i + 1]
        if length < 2 or i + length > len(payload):
            return None
        if t == opt_type:
            return payload[i + 2 : i + length]
        i += length
    return None


# --------------------------------------------------------------------------
# SSTP 客户端
# --------------------------------------------------------------------------

class SstpProbe:
    """最小化 SSTP 客户端: 建链 + PPP 协商 + 可选 TCP 三次握手。"""

    def __init__(self, host, port=443, user="vpn", password="vpn", timeout=15, sni=None):
        self.host = host
        self.port = port
        self.user = user or "vpn"
        self.password = password or "vpn"
        self.timeout = timeout
        self.sni = sni or host
        self.sock = None
        self.buf = b""
        self._id = 0
        self.my_ip = None

    # ---- 基础 IO ----

    def _recv_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SstpError("eof")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _read_line(self):
        while True:
            index = self.buf.find(b"\n")
            if index >= 0:
                line, self.buf = self.buf[:index], self.buf[index + 1 :]
                return line.decode("latin-1").rstrip("\r")
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SstpError("eof")
            self.buf += chunk

    def next_id(self):
        self._id = (self._id + 1) & 0xFF
        return self._id

    @staticmethod
    def _context(legacy):
        """legacy=True 时放宽到 TLS1.0 + 低安全级别, 兼容老版本 SoftEther。"""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False          # VPNGate 节点用自签证书
        ctx.verify_mode = ssl.CERT_NONE
        if not legacy:
            return ctx
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            except Exception:
                pass
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
            except Exception:
                pass
        return ctx

    def connect(self):
        last = None
        for legacy in (False, True):
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
            raw.settimeout(self.timeout)
            try:
                self.sock = self._context(legacy).wrap_socket(raw, server_hostname=self.sni)
                return
            except Exception as exc:
                last = exc
                try:
                    raw.close()
                except Exception:
                    pass
                if "timed out" in str(exc) or isinstance(exc, socket.timeout):
                    break                    # 网络不通, 换套件重试没有意义
        raise SstpError("tls: %s" % last)

    def send(self, data):
        self.sock.sendall(data)

    def read_packet(self):
        """读一个 SSTP 报文, 返回 (是否控制报文, 载荷)。"""
        header = self._recv_exact(4)
        length = struct.unpack(">H", header[2:4])[0] & 0x0FFF
        body = self._recv_exact(length - 4) if length > 4 else b""
        return (header[1] & 1) == 1, body

    @staticmethod
    def parse_ppp(data):
        """去掉 FF 03 前缀, 解析 PPP 帧。"""
        offset = 2 if len(data) >= 2 and data[0] == 0xFF and data[1] == 0x03 else 0
        if len(data) - offset < 4:
            return None
        protocol = struct.unpack(">H", data[offset : offset + 2])[0]
        if protocol == PPP_IPV4:
            return {"protocol": protocol, "ip": data[offset + 2 :], "raw": data[offset:]}
        if len(data) - offset < 6:
            return None
        return {
            "protocol": protocol,
            "code": data[offset + 2],
            "id": data[offset + 3],
            "payload": data[offset + 6 :],
            "raw": data[offset:],
        }

    # ---- 建链 ----

    def establish(self):
        import uuid as _uuid

        request = (
            "SSTP_DUPLEX_POST %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Content-Length: 18446744073709551615\r\n"
            "SSTPCORRELATIONID: {%s}\r\n\r\n" % (SSTP_PATH, self.host, _uuid.uuid4())
        ).encode()
        mru = struct.pack(">H", 1500)
        self.send(
            request
            + sstp_control(0x0001, [(1, struct.pack(">H", 1))])      # 封装协议 = PPP
            + sstp_data(ppp_frame(PPP_LCP, 1, self.next_id(), [(1, mru)]))
        )

        status = self._read_line()
        while self._read_line():
            pass
        if "200" not in status:
            raise SstpError("http %s" % status.strip())

        lcp_opened = False
        authenticated = False
        my_ip = None

        for _ in range(40):
            ctrl, body = self.read_packet()
            if ctrl:
                continue                       # 控制报文(CONNECT_ACK 等)无需回应
            ppp = self.parse_ppp(body)
            if not ppp:
                continue

            if ppp["protocol"] == PPP_LCP:
                if ppp["code"] == 1:           # Configure-Request -> Configure-Ack
                    ack = bytearray(ppp["raw"])
                    ack[2] = 2
                    if lcp_opened and not authenticated:
                        self.send(sstp_data(bytes(ack)) + sstp_data(pap_frame(self.next_id(), self.user, self.password)))
                        authenticated = True
                    else:
                        self.send(sstp_data(bytes(ack)))
                elif ppp["code"] == 2:         # 链路已开 -> 发 PAP 认证
                    lcp_opened = True
                    if not authenticated:
                        self.send(sstp_data(pap_frame(self.next_id(), self.user, self.password)))
                        authenticated = True

            elif ppp["protocol"] == PPP_PAP:
                if ppp["code"] == 2:           # 认证通过 -> 申请 IPCP 地址
                    self.send(sstp_data(ppp_frame(PPP_IPCP, 1, self.next_id(), [(3, b"\x00\x00\x00\x00")])))
                elif ppp["code"] == 3:
                    raise SstpError("pap rejected")

            elif ppp["protocol"] == PPP_IPCP:
                if ppp["code"] == 1:           # 对方也要地址 -> Ack
                    ack = bytearray(ppp["raw"])
                    ack[2] = 2
                    self.send(sstp_data(bytes(ack)))
                elif ppp["code"] == 3:         # Nak: 采纳对方给的 IP 再请求一次
                    option = find_option(ppp["payload"], 3)
                    if option:
                        self.send(sstp_data(ppp_frame(PPP_IPCP, 1, self.next_id(), [(3, option)])))
                elif ppp["code"] == 2:         # Ack: 拿到虚拟 IP
                    option = find_option(ppp["payload"], 3)
                    if option:
                        my_ip = ".".join(str(b) for b in option)
                        break

        if not my_ip:
            raise SstpError("no ip from ipcp")
        self.my_ip = my_ip
        return my_ip

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# 目标解析
# --------------------------------------------------------------------------

class Node:
    __slots__ = ("host", "port", "user", "password", "label", "link", "country")

    def __init__(self, host, port, user="vpn", password="vpn", label="", link="", country=""):
        self.host = host
        self.port = int(port)
        self.user = user or "vpn"
        self.password = password or "vpn"
        self.label = label or "%s:%s" % (host, port)
        self.link = link
        self.country = country or ""

    def __repr__(self):
        return "<Node %s>" % self.label


def nodes_from_csv(path, limit=None):
    """: 从 vpngate.csv 读取 (列: Country,Hostname,IP,Speed_Mbps,TCP_Port)。"""
    nodes = []
    with open(path, encoding="utf-8", newline="") as f:
        for row in csvmod.DictReader(f):
            host = (row.get("Hostname") or row.get("IP") or "").strip()
            port = (row.get("TCP_Port") or "").strip()
            country = (row.get("Country") or "").strip()
            if not host or not port.isdigit():
                continue
            node = Node(host, port, country=country)
            node.label = "%s (%s)" % (host, country)
            node.link = "sstp://vpn:vpn@%s:%s" % (host, port)
            nodes.append(node)
            if limit and len(nodes) >= limit:
                break
    return nodes


# --------------------------------------------------------------------------
# 检测
# --------------------------------------------------------------------------

def check_node(node, timeout, sni=None):
    probe = SstpProbe(node.host, node.port, node.user, node.password, timeout, sni)
    started = time.time()
    try:
        probe.connect()
        ip = probe.establish()
        detail = "ip=%s" % ip
        return node, True, "%s %.1fs" % (detail, time.time() - started)
    except Exception as exc:
        return node, False, "%s: %s" % (type(exc).__name__, exc)
    finally:
        probe.close()


def main():
    parser = argparse.ArgumentParser(description="用 SSTP 握手验证 VPNGate 节点有效性(无需 xray)")
    parser.add_argument("--csv", required=True, help="vpngate.csv (用 Country + Hostname + TCP_Port)")
    parser.add_argument("--workers", type=int, default=16, help="并发数 (默认 16)")
    parser.add_argument("--timeout", type=int, default=15, help="单节点超时秒数 (默认 15)")
    parser.add_argument("--limit", type=int, help="只测前 N 个")
    parser.add_argument("--user", default="vpn", help="PAP 用户名 (默认 vpn)")
    parser.add_argument("--password", default="vpn", help="PAP 密码 (默认 vpn)")
    parser.add_argument("--sni", help="TLS SNI (默认用节点域名)")
    parser.add_argument("--out", default="valid_nodes.txt", help="把有效节点写入该文件(默认 valid_nodes.txt)")
    parser.add_argument("--verbose", action="store_true", help="逐条打印结果")
    args = parser.parse_args()

    nodes = nodes_from_csv(args.csv, args.limit)
    source = args.csv

    if not nodes:
        print("没有解析到任何节点")
        return 0

    print("待测节点: %d (来源 %s)" % (len(nodes), source))

    valid, invalid = [], []
    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(check_node, n, args.timeout, args.sni): n for n in nodes}
        for fut in as_completed(futures):
            node, ok, detail = fut.result()
            (valid if ok else invalid).append((node, detail))
            done += 1
            if args.verbose:
                print("[%s] %-46s %s" % ("OK " if ok else "BAD", node.label, detail), flush=True)
            elif done % 50 == 0 or done == len(nodes):
                print("进度 %d/%d: 有效 %d, 无效 %d" % (done, len(nodes), len(valid), len(invalid)), flush=True)

    ratio = len(valid) / len(nodes)
    print("有效: %d, 无效: %d, 有效比例: %.1f%%" % (len(valid), len(invalid), ratio * 100))
    for node, detail in invalid[:20]:
        print("  - 无效 %s (%s)" % (node.label, detail))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            for node, _ in valid:
                f.write("sstp://vpn:vpn@%s:%d#%s\n" % (node.host, node.port, node.country))
        print("有效节点已写入: %s (%d 条)" % (args.out, len(valid)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
