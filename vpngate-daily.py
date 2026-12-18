#!/usr/bin/env python3


import base64
import csv
import datetime
import os
import re
import sys

API_URL = "http://www.vpngate.net/api/iphone/"
HEADER = ["Country", "Hostname", "IP", "Speed_Mbps", "TCP_Port"]
TIMEOUT = 60

# 固定输出文件名，供 sstp_check.py 使用
OUTPUT_CSV = "/workspace/gate.csv"


def fetch_api():
    import urllib.request

    req = urllib.request.Request(
        API_URL, headers={"User-Agent": "Mozilla/5.0 (vpngate-daily/1.0)"}
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_rows(text):
    """解析 API CSV, 返回 [(Country, Hostname, IP, Speed_Mbps, TCP_Port)]."""
    nodes = []
    reader = csv.reader(text.splitlines())
    for r in reader:
        if not r or r[0].startswith("*") or r[0].startswith("#"):
            continue
        if len(r) < 15:
            continue
        short_host, ip, _score, _ping, speed_raw, country = r[0], r[1], r[2], r[3], r[4], r[5]
        try:
            cfg = base64.b64decode(r[14]).decode("utf-8", errors="replace")
        except Exception:
            continue
        protos = set(re.findall(r"^proto\s+(\S+)", cfg, re.M))
        ports = re.findall(r"^remote\s+\S+\s+(\d+)", cfg, re.M)
        if "tcp" not in protos or not ports:
            continue  # 无 TCP 入口，丢弃
        try:
            mbps = f"{int(speed_raw) / 1_000_000:.2f}"
        except ValueError:
            continue
        hostname = f"{short_host}.opengw.net"
        nodes.append((country.strip(), hostname, ip.strip(), mbps, ports[0]))
    # 去重(同一 Hostname 只保留一次) + 排序: Country 升序, Speed 降序
    seen = set()
    uniq = []
    for n in nodes:
        if n[1] not in seen:
            seen.add(n[1])
            uniq.append(n)
    uniq.sort(key=lambda n: (n[0].lower(), -float(n[3])))
    return uniq


def save_to_file(nodes, filepath=OUTPUT_CSV):
    """保存节点数据到固定文件 gate.csv（覆盖写入）。"""
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(HEADER)
        writer.writerows(nodes)
    return filepath


def main():
    print("开始抓取 Gate 数据...")
    try:
        text = fetch_api()
    except Exception as e:
        print(f"抓取失败: {e}")
        return 1
    
    nodes = parse_rows(text)
    print(f"API 返回 {len(nodes)} 个 TCP 中继")
    if not nodes:
        print("解析结果为空，跳过保存")
        return 1

    filepath = save_to_file(nodes)
    print(f"已保存 {len(nodes)} 个节点到: {filepath}")
    print("完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
