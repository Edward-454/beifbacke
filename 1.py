import requests
import time
import os

# 从 GitHub Actions 环境变量中读取
CHECK_API_URL = os.getenv("CHECK_API_URL")
CHECK_TOKEN = os.getenv("CHECK_TOKEN")
SOURCE_URL = os.getenv("CHECK_TOKEN1")
OUTPUT_FILE = "rejjet.txt"

def get_proxy_info(proxy_url):
    # 确保变量存在
    if not CHECK_API_URL or not CHECK_TOKEN:
        print("错误: 未找到环境变量 CHECK_API_URL 或 CHECK_TOKEN")
        return None

    params = {
        "token": CHECK_TOKEN,
        "proxy": proxy_url
    }
    try:
        response = requests.get(CHECK_API_URL, params=params, timeout=15)
        if response.status_code == 200:
            data = response.json()
            if data.get("success") is true:
                # 提取 abuser_score 数值
                score_str = data.get("company", {}).get("abuser_score", "0 (Unknown)")
                try:
                    score_val = float(score_str.split()[0])
                except (ValueError, IndexError):
                    score_val = 999.0
                
                return {
                    "line": f"{proxy_url:<40} {data.get('loc', 'UN'):<5} {score_str}",
                    "score": score_val
                }
    except Exception:
        pass
    return None

def main():
    print("正在拉取远程代理列表...")
    try:
        resp = requests.get(SOURCE_URL, timeout=30)
        all_lines = resp.text.splitlines()
    except Exception as e:
        print(f"无法获取源数据: {e}")
        return

    # 仅过滤 SOCKS5
    socks5_list = [line.strip() for line in all_lines if line.strip().startswith("socks5://")]
    total = len(socks5_list)
    print(f"共找到 {total} 条 SOCKS5 代理，开始顺序检测...")

    valid_results = []
    for index, proxy in enumerate(socks5_list, 1):
        result = get_proxy_info(proxy)
        if result:
            valid_results.append(result)
            print(f"[{index}/{total}] 有效: {proxy}")
        
        # 顺序执行，每秒约 2-3 个请求，保护 API
        time.sleep(0.4)

    # 排序：评分越低（风险越小）越靠前
    valid_results.sort(key=lambda x: x['score'])

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for item in valid_results:
            f.write(item["line"] + "\n")

    print(f"任务完成，保存数量: {len(valid_results)}")

if __name__ == "__main__":
    main()
