#!/usr/bin/env python3

import argparse
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request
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

DEFAULT_API_URL = os.environ.get("CHECK_API_URL")
API_CHECK_WORKERS = 4
API_CHECK_RETRIES = 2
API_CHECK_DELAY = (0.3, 1.0)


class SstpError(Exception):
    pass


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def sstp_data(ppp):
    size = 6 + len(ppp)
    return bytes([0x10, 0x00, ((size >> 8) & 0x0F) | 0x80, size & 0xFF, 0xFF, 0x03]) + ppp


def sstp_control(message_type, attributes=()):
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
    i = 0
    while i + 2 <= len(payload):
        t, length = payload[i], payload[i + 1]
        if length < 2 or i + length > len(payload):
            return None
        if t == opt_type:
            return payload[i + 2 : i + length]
        i += length
    return None


def icmp_packet(ident, seq, payload):
    header = struct.pack(">BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    packet = header + payload
    csum = checksum(packet)
    packet = struct.pack(">BBH", 8, 0, csum) + packet[4:]
    return packet


def ipv4_packet(src, dst, proto, payload):
    header_len = 5
    total_len = 20 + len(payload)
    header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    csum = checksum(header)
    header = header[:10] + struct.pack(">H", csum) + header[12:]
    return header + payload


class SstpProbe:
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
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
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
                    break
        raise SstpError("tls: %s" % last)

    def send(self, data):
        self.sock.sendall(data)

    def read_packet(self):
        header = self._recv_exact(4)
        length = struct.unpack(">H", header[2:4])[0] & 0x0FFF
        body = self._recv_exact(length - 4) if length > 4 else b""
        return (header[1] & 1) == 1, body

    @staticmethod
    def parse_ppp(data):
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
            + sstp_control(0x0001, [(1, struct.pack(">H", 1))])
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
                continue
            ppp = self.parse_ppp(body)
            if not ppp:
                continue

            if ppp["protocol"] == PPP_LCP:
                if ppp["code"] == 1:
                    ack = bytearray(ppp["raw"])
                    ack[2] = 2
                    if lcp_opened and not authenticated:
                        self.send(sstp_data(bytes(ack)) + sstp_data(pap_frame(self.next_id(), self.user, self.password)))
                        authenticated = True
                    else:
                        self.send(sstp_data(bytes(ack)))
                elif ppp["code"] == 2:
                    lcp_opened = True
                    if not authenticated:
                        self.send(sstp_data(pap_frame(self.next_id(), self.user, self.password)))
                        authenticated = True

            elif ppp["protocol"] == PPP_PAP:
                if ppp["code"] == 2:
                    self.send(sstp_data(ppp_frame(PPP_IPCP, 1, self.next_id(), [(3, b"\x00\x00\x00\x00")])))
                elif ppp["code"] == 3:
                    raise SstpError("pap rejected")

            elif ppp["protocol"] == PPP_IPCP:
                if ppp["code"] == 1:
                    ack = bytearray(ppp["raw"])
                    ack[2] = 2
                    self.send(sstp_data(bytes(ack)))
                elif ppp["code"] == 3:
                    option = find_option(ppp["payload"], 3)
                    if option:
                        self.send(sstp_data(ppp_frame(PPP_IPCP, 1, self.next_id(), [(3, option)])))
                elif ppp["code"] == 2:
                    option = find_option(ppp["payload"], 3)
                    if option:
                        my_ip = ".".join(str(b) for b in option)
                        break

        if not my_ip:
            raise SstpError("no ip from ipcp")
        self.my_ip = my_ip
        return my_ip

    def send_ip(self, packet):
        self.send(sstp_data(struct.pack(">H", PPP_IPV4) + packet))

    def drain(self, seconds):
        end = time.time() + seconds
        total = 0
        while time.time() < end:
            self.sock.settimeout(max(0.1, end - time.time()))
            try:
                ctrl, body = self.read_packet()
            except (socket.timeout, SstpError):
                break
            if ctrl:
                continue
            total += len(body)
        return total

    def speed_test(self, target="8.8.8.8", count=10, size=1200, max_wait=10):
        payload = b"\x41" * size
        ident = 0x1234
        got = 0
        rtts = []
        start = time.time()
        deadline = start + max_wait
        seq = 1
        while seq <= count and time.time() < deadline:
            pkt = ipv4_packet(self.my_ip, target, 1, icmp_packet(ident, seq, payload))
            self.send_ip(pkt)
            t0 = time.time()
            sub_deadline = time.time() + max_wait
            while time.time() < sub_deadline and time.time() < deadline:
                self.sock.settimeout(max(0.1, min(sub_deadline, deadline) - time.time()))
                try:
                    ctrl, body = self.read_packet()
                except (socket.timeout, SstpError):
                    break
                if ctrl:
                    continue
                ppp = self.parse_ppp(body)
                if not ppp or ppp.get("protocol") != PPP_IPV4:
                    continue
                ip = ppp["ip"]
                if len(ip) < 28:
                    continue
                ihl = (ip[0] & 0x0F) * 4
                if ip[9] != 1 or ip[ihl] != 0:
                    continue
                reply_seq = ((ip[ihl + 6] << 8) | ip[ihl + 7]) & 0xFFFF
                if reply_seq == (seq & 0xFFFF):
                    rtts.append(time.time() - t0)
                    got += 1
                    break
            seq += 1
        elapsed = time.time() - start
        total_rtt = sum(rtts)
        if got == 0 or total_rtt <= 0:
            return 0.0, 0, elapsed
        rtt_avg = total_rtt / got
        throughput = (size * 2 + 56) * 8 / rtt_avg / 1_000_000
        return throughput, got, elapsed

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class Node:
    __slots__ = ("host", "port", "user", "password", "label", "link", "country", "speed")

    def __init__(self, host, port, user="vpn", password="vpn", label="", link="", country=""):
        self.host = host
        self.port = int(port)
        self.user = user or "vpn"
        self.password = password or "vpn"
        self.label = label or "%s:%s" % (host, port)
        self.link = link
        self.country = country or ""
        self.speed = 0.0

    def __repr__(self):
        return "<Node %s>" % self.label


def nodes_from_csv(path, limit=None):
    nodes = []
    with open(path, encoding="utf-8", newline="") as f:
        import csv as csvmod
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


def check_deploy_url(url=DEFAULT_API_URL):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sstp_check"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            print("部署项目 URL 可访问: %s (HTTP %d)" % (url, resp.status))
            return True
    except Exception as exc:
        print("部署项目 URL 不可访问: %s (%s: %s)" % (url, type(exc).__name__, exc))
        return False


def api_check_node(node, api_base, timeout=15):
    """阶段1：调用 Workers /check?proxy=sstp://user:pass@host:port，仅 success:true 才放行。"""
    link = node.link or "sstp://%s:%s@%s:%d" % (node.user, node.password, node.host, node.port)
    url = api_base.rstrip("/") + "/check?proxy=" + urllib.parse.quote(link, safe=":/@")
    last_err = None
    for attempt in range(API_CHECK_RETRIES + 1):
        try:
            time.sleep(random.uniform(*API_CHECK_DELAY))
            req = urllib.request.Request(url, headers={"User-Agent": "sstp_check"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("success") is True:
                return node, True, "api=ok"
            return node, False, "api=fail"
        except Exception as exc:
            last_err = exc
            if attempt < API_CHECK_RETRIES:
                time.sleep(1.0 + attempt)
    return node, False, "api=error (%s)" % (type(last_err).__name__ if last_err else "unknown")


def check_node(node, timeout, sni=None, do_speed=False, speed_count=20, min_speed=0.0):
    probe = SstpProbe(node.host, node.port, node.user, node.password, timeout, sni)
    started = time.time()
    try:
        probe.connect()
        ip = probe.establish()
        detail = "ip=%s" % ip
        if do_speed:
            speed, got, elapsed = probe.speed_test(count=speed_count)
            node.speed = speed
            detail = "ip=%s speed=%.2fMbps replies=%d/%d" % (ip, speed, got, speed_count)
            if speed < min_speed:
                return node, False, detail + " (低于阈值 %.2f)" % min_speed
        detail += " %.1fs" % (time.time() - started)
        return node, True, detail
    except Exception as exc:
        return node, False, "%s: %s" % (type(exc).__name__, exc)
    finally:
        probe.close()


def update_cloudflare_dns(proxies, api_token, zone_id, record_name):
    """Cloudflare DNS TXT 记录更新：先删除旧记录再创建新记录。"""
    if not api_token or not zone_id or not record_name:
        print("Cloudflare DNS 更新跳过：缺少 CF_API_TOKEN / CF_ZONE_ID / CF_RECORD_NAME")
        return False

    base = "https://api.cloudflare.com/client/v4/zones/%s/dns_records" % zone_id
    headers = {
        "Authorization": "Bearer %s" % api_token,
        "Content-Type": "application/json",
    }

    # 1. 查询旧 TXT 记录
    try:
        url = base + "?type=TXT&name=%s" % urllib.parse.quote(record_name, safe="")
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        old_records = data.get("result", []) if isinstance(data, dict) else []
    except Exception as exc:
        print("Cloudflare 查询旧记录失败: %s" % (type(exc).__name__))
        old_records = []

    # 2. 删除旧记录（带重试）
    for rec in old_records:
        rid = rec.get("id")
        if not rid:
            continue
        deleted = False
        for attempt in range(3):
            try:
                del_url = base + "/%s" % rid
                del_req = urllib.request.Request(del_url, headers=headers, method="DELETE")
                with urllib.request.urlopen(del_req, timeout=30) as resp:
                    del_data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if isinstance(del_data, dict) and del_data.get("success"):
                    print("  已删除旧记录: %s" % rec.get("content", "")[:60])
                    deleted = True
                    break
                else:
                    print("  删除旧记录返回失败: %s" % (del_data.get("errors") if isinstance(del_data, dict) else del_data))
            except Exception as exc:
                print("  删除旧记录异常(第%d次): %s" % (attempt + 1, type(exc).__name__))
                if attempt < 2:
                    time.sleep(2)
        if not deleted:
            print("  无法删除旧记录 %s，继续创建新记录" % rid)

    # 3. 创建新 TXT 记录（Cloudflare 要求 TXT 内容前后使用双引号包裹）
    content = '"' + ",".join(proxies) + '"'
    payload = json.dumps({
        "type": "TXT",
        "name": record_name,
        "content": content,
        "ttl": 120,
    }).encode("utf-8")

    try:
        create_req = urllib.request.Request(base, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(create_req, timeout=15) as resp:
            result = json.loads(resp.read().decode("utf-8", errors="replace"))
        if isinstance(result, dict) and result.get("success"):
            print("Cloudflare DNS TXT 更新成功: %s" % record_name)
            print("  内容: %s" % content)
            return True
        print("Cloudflare DNS 更新失败: %s" % (result.get("errors") if isinstance(result, dict) else result))
        return False
    except Exception as exc:
        print("Cloudflare DNS 创建记录失败: %s" % (type(exc).__name__))
        return False


def main():
    # 现有功能前先执行：部署项目 URL 检测
    check_deploy_url(DEFAULT_API_URL)

    parser = argparse.ArgumentParser(description="SSTP 两阶段检测：Workers API -> 本地握手")
    parser.add_argument("--csv", required=True, help="gate.csv / vpngate.csv")
    parser.add_argument("--workers", type=int, default=8, help="本地握手并发数")
    parser.add_argument("--timeout", type=int, default=15, help="本地握手超时秒")
    parser.add_argument("--limit", type=int, help="限制节点数量")
    parser.add_argument("--user", default="vpn")
    parser.add_argument("--password", default="vpn")
    parser.add_argument("--sni")
    parser.add_argument("--speed", action="store_true", help="启用隧道内测速")
    parser.add_argument("--speed-count", type=int, default=10, help="测速发包数量")
    parser.add_argument("--min-speed", type=float, default=0.0, help="最低速度阈值 Mbps")
    parser.add_argument("--out", default="valid_nodes.txt", help="输出文件")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--api-base", default=DEFAULT_API_URL, help="Workers API 基础 URL")
    parser.add_argument("--api-workers", type=int, default=API_CHECK_WORKERS, help="API 检测并发数")
    args = parser.parse_args()

    nodes = nodes_from_csv(args.csv, args.limit)
    if not nodes:
        print("没有解析到任何节点")
        return 0

    # 统一凭据（不打印）
    for n in nodes:
        n.user = args.user
        n.password = args.password

    print("待测: %d (来源 %s)" % (len(nodes), args.csv))

    # ---------- 阶段1：Workers API 检测 ----------
    print("\n[阶段1] Workers API 检测 (并发=%d) ..." % args.api_workers)
    api_passed = []
    api_failed = 0
    done = 0
    with ThreadPoolExecutor(max_workers=args.api_workers) as ex:
        futures = {ex.submit(api_check_node, n, args.api_base): n for n in nodes}
        for fut in as_completed(futures):
            node, ok, detail = fut.result()
            done += 1
            if ok:
                api_passed.append(node)
            else:
                api_failed += 1
            if args.verbose:
                print("  [%s] %-46s %s" % ("OK " if ok else "BAD", node.label, detail), flush=True)
            elif done % 10 == 0 or done == len(nodes):
                print("  进度 %d/%d: 通过 %d, 丢弃 %d" % (done, len(nodes), len(api_passed), api_failed), flush=True)

    print("  API 通过: %d, 丢弃: %d" % (len(api_passed), api_failed))
    if not api_passed:
        print("没有节点通过 API 检测，结束。")
        return 0

    # ---------- 阶段2：本地握手检测 ----------
    print("\n[阶段2] 本地握手检测 (并发=%d) ..." % args.workers)
    valid, invalid = [], []
    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {
            ex.submit(check_node, n, args.timeout, args.sni, args.speed, args.speed_count, args.min_speed): n
            for n in api_passed
        }
        for fut in as_completed(futures):
            node, ok, detail = fut.result()
            (valid if ok else invalid).append((node, detail))
            done += 1
            if args.verbose:
                print("  [%s] %-46s %s" % ("OK " if ok else "BAD", node.label, detail), flush=True)
            elif done % 10 == 0 or done == len(api_passed):
                print("  进度 %d/%d: 有效 %d, 无效 %d" % (done, len(api_passed), len(valid), len(invalid)), flush=True)

    ratio = len(valid) / len(api_passed) if api_passed else 0
    print("  本地有效: %d, 无效: %d, 有效比例: %.1f%%" % (len(valid), len(invalid), ratio * 100))

    valid.sort(key=lambda x: x[0].speed, reverse=True)

    # 取排行前6个代理
    top5 = [node.link for node, _ in valid[:5]]
    print("\n排行前5代理:")
    for link in top5:
        print("  %s" % link)

    # Cloudflare DNS TXT 更新
    cf_token = os.environ.get("CF_API_TOKEN", "").strip()
    cf_zone = os.environ.get("CF_ZONE_ID", "").strip()
    cf_name = os.environ.get("CF_RECORD_NAME", "").strip()
    if top6:
        print("\n[Cloudflare DNS] 更新 TXT 记录 ...")
        update_cloudflare_dns(top6, cf_token, cf_zone, cf_name)
    else:
        print("\n没有有效节点，跳过 DNS 更新。")

    print("\n无效(前20):")
    for node, detail in invalid[:20]:
        print("  - %s (%s)" % (node.label, detail))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            for node, _ in valid:
                if args.speed:
                    f.write("sstp://%s:%d#%s速度%.2fm/s\n" % (node.host, node.port, node.country, node.speed))
                else:
                    f.write("sstp://%s:%d#%s\n" % (node.host, node.port, node.country))
        print("\n双重验证通过已写入: %s (%d 条)" % (args.out, len(valid)))

    return 0


if __name__ == "__main__":
    sys.exit(main())
