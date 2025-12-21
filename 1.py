import requests
import time
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

# 配置环境变量
CHECK_API_URL = os.getenv("CHECK_API_URL")
CHECK_TOKEN = os.getenv("CHECK_TOKEN")
SOURCE_URL = os.getenv("CHECK_TOKEN1")
OUTPUT_FILE = "rejjet.txt"

# 并发线程数，建议 10-20 之间
MAX_WORKERS = 8
# 用于多线程安全打印和计数
print_lock = Lock()
counter = 0

def get_proxy_info(proxy_url):
    """检测单个代理的详细信息"""
    if not CHECK_API_URL or not CHECK_TOKEN:
        return None

    params = {"token": CHECK_TOKEN, "proxy": proxy_url}
    
    try:
        # 适当缩短超时时间，10s 对于检测接口通常足够了
        response = requests.get(CHECK_API_URL, params=params, timeout=12)
        
        if response.status_code != 200:
            return None

        data = response.json()
        
        if data.get("success") is True:
            # 提取 abuser_score
            score_str = data.get("company", {}).get("abuser_score", "0")
            try:
                # 处理类似 "0.0259 (Low)" 这种字符串
                score_val = float(str(score_str).split()[0])
            except (ValueError, IndexError):
                score_val = 999.0

            return {
                "line": f"{proxy_url:<40} {data.get('loc', 'UN'):<5} {score_str}",
                "score": score_val,
                "loc": data.get('loc', 'UN'),
                "status": "有效"
            }
        else:
            # 记录特定的 API 错误，有助于排查是否触发了速率限制
            return None

    except Exception:
        return None

def process_and_print(proxy, total):
    """线程执行函数"""
    global counter
    result = get_proxy_info(proxy)
    
    with print_lock:
        counter += 1
        status = result['status'] if result else "无效"
        score = result['score'] if result else "-"
        loc = result['loc'] if result else "UN"
        
        # 简易进度条
        percent = int(counter / total * 100)
        bar = "█" * (percent // 4) + "-" * (25 - (percent // 4))
        print(f"[{counter:03d}/{total}] |{bar}| {status} | {proxy:<35} | 分数: {score} | 位置: {loc}")
        
    return result

def main():
    if not SOURCE_URL:
        print("错误: 请先设置 SOURCE_URL 环境变量")
        return

    print(f"🚀 正在拉取远程代理列表...")
    try:
        resp = requests.get(SOURCE_URL, timeout=30)
        resp.raise_for_status()
        all_lines = resp.text.splitlines()
    except Exception as e:
        print(f"❌ 无法获取源数据: {e}")
        return

    # 提取并去重
    socks5_list = list(set([line.strip() for line in all_lines if line.strip().startswith("socks5://")]))
    total = len(socks5_list)
    print(f"🔍 共找到 {total} 条唯一 SOCKS5 代理，使用 {MAX_WORKERS} 线程开始并发检测...\n")

    valid_results = []
    
    # 使用线程池加速
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [executor.submit(process_and_print, proxy, total) for proxy in socks5_list]
        
        for future in as_completed(futures):
            res = future.result()
            if res:
                valid_results.append(res)

    # 按分数升序排列（分值越低质量可能越高）
    valid_results.sort(key=lambda x: x['score'])

    # 写入文件
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for item in valid_results:
            f.write(item["line"] + "\n")

    print(f"\n✅ 任务完成！")
    print(f"📊 总数: {total} | 有效: {len(valid_results)} | 结果已保存至: {OUTPUT_FILE}")

if __name__ == "__main__":
    main()
