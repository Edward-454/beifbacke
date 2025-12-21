import requests
import time
import os

CHECK_API_URL = os.getenv("CHECK_API_URL")
CHECK_TOKEN = os.getenv("CHECK_TOKEN")
SOURCE_URL = os.getenv("CHECK_TOKEN1")
OUTPUT_FILE = "rejjet.txt"

def get_proxy_info(proxy_url):
    """调用 API 获取代理信息，增加 GitHub Actions 容错处理"""
    if not CHECK_API_URL or not CHECK_TOKEN:
        print("错误: 未找到环境变量 CHECK_API_URL 或 CHECK_TOKEN")
        return None

    params = {
        "token": CHECK_TOKEN,
        "proxy": proxy_url
    }

    try:
        response = requests.get(CHECK_API_URL, params=params, timeout=15)
        if response.status_code != 200:
            print(f"请求失败 [{response.status_code}]: {proxy_url}")
            return None

        # 尝试解析 JSON
        try:
            data = response.json()
        except Exception:
            # 如果解析失败，打印前200字符调试
            print(f"JSON解析失败: {proxy_url} -> 响应前200字符: {repr(response.text[:200])}")
            return None

        if data.get("success") is True:
            score_str = data.get("company", {}).get("abuser_score", "0 (Unknown)")
            try:
                score_val = float(score_str.split()[0])
            except (ValueError, IndexError):
                score_val = 999.0

            return {
                "line": f"{proxy_url:<40} {data.get('loc', 'UN'):<5} {score_str}",
                "score": score_val,
                "loc": data.get('loc', 'UN'),
                "score_val": score_val
            }
        else:
            print(f"API返回失败: {proxy_url} -> {data}")
            return None

    except Exception as e:
        print(f"请求异常: {proxy_url} -> {e}")
        return None

def print_progress(index, total, proxy, result):
    """显示检测进度"""
    bar_len = 30
    filled_len = int(bar_len * index / total)
    bar = "█" * filled_len + "-" * (bar_len - filled_len)

    status = "有效" if result else "无效"
    score = f"{result['score_val']}" if result else "-"
    loc = result['loc'] if result else "UN"

    print(f"[{index}/{total}] |{bar}| {status} | {proxy} | 分数: {score} | 位置: {loc}")

def main():
    print("正在拉取远程代理列表...")
    try:
        resp = requests.get(SOURCE_URL, timeout=30)
        all_lines = resp.text.splitlines()
    except Exception as e:
        print(f"无法获取源数据: {e}")
        return

    socks5_list = [line.strip() for line in all_lines if line.strip().startswith("socks5://")]
    total = len(socks5_list)
    print(f"共找到 {total} 条 SOCKS5 代理，开始顺序检测...")

    valid_results = []
    for index, proxy in enumerate(socks5_list, 1):
        result = get_proxy_info(proxy)
        if result:
            valid_results.append(result)
        print_progress(index, total, proxy, result)
        time.sleep(0.4)

    valid_results.sort(key=lambda x: x['score'])

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for item in valid_results:
            f.write(item["line"] + "\n")

    print(f"任务完成，保存数量: {len(valid_results)}")

if __name__ == "__main__":
    main()
