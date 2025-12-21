import requests
import time

# --- 配置变量 ---
CHECK_API_URL = "https://s5.frdse4yt.dpdns.org/check"
CHECK_TOKEN = "test152"
SOURCE_URL = "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/all/data.txt"
OUTPUT_FILE = "rejjet.txt"

def get_proxy_info(proxy_url):
    """调用 API 检测代理并获取 abuser_score"""
    params = {
        "token": CHECK_TOKEN,
        "proxy": proxy_url
    }
    try:
        # 设置超时，防止死代理导致脚本卡住
        response = requests.get(CHECK_API_URL, params=params, timeout=15)
        if response.status_code == 200:
            data = response.json()
            # 必须 success 字段为 true
            if data.get("success") is True:
                score_str = data.get("company", {}).get("abuser_score", "0 (Unknown)")
                # 提取数值部分用于排序，例如 "0.0019 (Low)" 提取出 0.0019
                try:
                    score_val = float(score_str.split()[0])
                except (ValueError, IndexError):
                    score_val = 999.0  # 解析失败则排在最后
                
                return {
                    "line": f"{proxy_url:<40} {data.get('loc', 'UN'):<5} {score_str}",
                    "score": score_val
                }
    except Exception as e:
        print(f"检测出错 {proxy_url}: {e}")
    return None

def main():
    print("正在下载远程代理列表...")
    try:
        resp = requests.get(SOURCE_URL, timeout=30)
        resp.raise_for_status()
        all_lines = resp.text.splitlines()
    except Exception as e:
        print(f"无法获取源数据: {e}")
        return

    # --- 核心修改：仅保留 socks5 数据 ---
    socks5_list = [line.strip() for line in all_lines if line.strip().startswith("socks5://")]
    total = len(socks5_list)
    print(f"筛选完成，共找到 {total} 条 SOCKS5 代理。开始顺序检测...")

    valid_results = []
    
    for index, proxy in enumerate(socks5_list, 1):
        # 顺序执行，不使用并发
        result = get_proxy_info(proxy)
        if result:
            valid_results.append(result)
            print(f"[{index}/{total}] 有效: {proxy}")
        else:
            if index % 10 == 0:
                print(f"[{index}/{total}] 正在扫描...")
        
        # 每次请求后稍微停顿，确保稳定性
        time.sleep(0.3)

    # 依照 abuser_score 数值从小到大排序
    valid_results.sort(key=lambda x: x['score'])

    # 保存到文件
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for item in valid_results:
            f.write(item["line"] + "\n")

    print(f"检测任务结束，共保存 {len(valid_results)} 条有效数据至 {OUTPUT_FILE}")

if __name__ == "__main__":
    main()
