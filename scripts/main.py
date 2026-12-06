import nest_asyncio; nest_asyncio.apply()
import logging
import logging.config
import os
import sys
import time
import json
import random
from error_watcher import ErrorWatcher
from sensor_updator import SensorUpdator

from datetime import datetime, timedelta
from const import *
from data_fetcher import DataFetcher


def wait_for_delay(seconds: int, reason: str = ""):
    """
    阻塞式延迟，并打印倒计时，便于观察容器启动状态
    """
    if seconds <= 0:
        return
    logging.info(f"⏳ 开始延迟等待 {seconds} 秒 {reason}（容器/设备初始化）...")
    # 每 10 秒打印一次进度（如果总时长小于 30 秒则每 5 秒打印）
    step = 10 if seconds >= 30 else 5
    remaining = seconds
    while remaining > 0:
        time.sleep(min(step, remaining))
        remaining -= step
        if remaining > 0:
            logging.info(f"   还剩 {remaining} 秒...")
    logging.info(f"✅ 延迟结束，开始执行任务。")


def main():
    global RETRY_TIMES_LIMIT
    if 'PYTHON_IN_DOCKER' not in os.environ:
        # 读取 .env 文件
        import dotenv
        dotenv.load_dotenv(verbose=True)

    try:
        PHONE_NUMBER = os.getenv("PHONE_NUMBER")
        logging.info(f"读取环境变量 PHONE_NUMBER : {PHONE_NUMBER}")
        PASSWORD = os.getenv("PASSWORD")
        JOB_START_TIME = os.getenv("JOB_START_TIME", "07:00").strip('"').strip("'")
        LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
        VERSION = os.getenv("VERSION")
        RETRY_TIMES_LIMIT = int(os.getenv("RETRY_TIMES_LIMIT", 5))

        # 新增：启动延迟（秒），用于等待容器/设备就绪
        STARTUP_DELAY = int(os.getenv("STARTUP_DELAY", 60))
        # 新增：每次任务执行之间的最小间隔（秒），防止设备反应慢导致失败
        TASK_INTERVAL_DELAY = int(os.getenv("TASK_INTERVAL_DELAY", 10))
        # 新增：失败重试前的额外等待（秒）
        RETRY_BACKOFF = int(os.getenv("RETRY_BACKOFF", 15))
        # 新增：随机延迟窗口（分钟），模拟人类登录规避风控，默认15分钟内
        MAX_RANDOM_DELAY_MINUTES = int(os.getenv("MAX_RANDOM_DELAY_MINUTES", 15))

        logger_init(LOG_LEVEL)
        logging.info(f"当前以Docker镜像方式运行。")
    except Exception as e:
        logging.error(f"读取 .env 文件失败，程序将退出，错误信息: {e}。")
        sys.exit()

    logging.info(f"当前仓库版本为 {VERSION}，仓库地址为 https://github.com/ARC-MX/sgcc_electricity_new.git")
    current_datetime = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    logging.info(f"当前日期为 {current_datetime}。")

    # ============ 关键：容器启动后先等待一段时间 ============
    # 让网络栈、DNS、依赖的传感器（如 HomeAssistant）先就绪
    wait_for_delay(STARTUP_DELAY, "（容器/设备启动缓冲）")

    logging.info(f"开始初始化 ErrorWatcher")
    ErrorWatcher.init(root_dir='/data/errors')
    logging.info(f'ErrorWatcher 初始化完成！')

    # 再稍微等一下，确保 ErrorWatcher 的文件系统挂载完成
    wait_for_delay(3, "（等待文件系统挂载完成）")

    fetcher = DataFetcher(PHONE_NUMBER, PASSWORD)
    updator = SensorUpdator()

    # 打印计划执行时间（仅作日志参考，实际执行由 cron 触发）
    parsed_time = datetime.strptime(JOB_START_TIME, "%H:%M")
    logging.info(f"当前登录用户名为 {PHONE_NUMBER}，任务将由 cron 在每天 {parsed_time.strftime('%H:%M')} 触发。")

    # ============ 随机延迟：模拟人类登录时间，规避风控 ============
    # 在 0 ~ MAX_RANDOM_DELAY_MINUTES 分钟之间随机等待，默认15分钟内
    random_delay_seconds = random.randint(0, MAX_RANDOM_DELAY_MINUTES * 60)
    logging.info(f"🎲 随机延迟 {random_delay_seconds} 秒（约 {random_delay_seconds/60:.1f} 分钟）后执行，规避风控...")
    wait_for_delay(random_delay_seconds, "（随机延迟窗口）")

    # ============ 执行前缓冲，避免与容器其他启动任务抢资源 ============
    wait_for_delay(TASK_INTERVAL_DELAY, "（执行前缓冲）")

    logging.info("正在从国家电网获取数据...")
    run_task(fetcher, TASK_INTERVAL_DELAY, RETRY_BACKOFF)

    # ============ 任务执行完毕，程序正常退出，容器由 --rm 自动删除 ============
    logging.info("✅ 本次任务全部完成，程序退出。")


def run_task(data_fetcher: DataFetcher, interval_delay: int = 10, retry_backoff: int = 15):
    """
    执行任务，支持：
    - interval_delay: 每次执行前的缓冲延迟（防止设备反应慢）
    - retry_backoff: 失败重试前额外等待时间
    """
    # 每次执行前先缓冲一下
    if interval_delay > 0:
        logging.info(f"⏳ 任务执行前缓冲 {interval_delay} 秒...")
        time.sleep(interval_delay)

    for retry_times in range(1, RETRY_TIMES_LIMIT + 1):
        try:
            data_fetcher.fetch()
            logging.info("✅ 任务执行成功。")
            return
        except RuntimeError as e:
            # LLM 配置错误等不可恢复错误，立即退出
            logging.error(f"致命错误，程序退出: {e}")
            sys.exit(1)
        except Exception as e:
            logging.error(
                f"状态刷新任务失败，原因是 [{e}]，还剩 {RETRY_TIMES_LIMIT - retry_times} 次重试机会。"
            )
            if retry_times < RETRY_TIMES_LIMIT:
                # 重试前再等待一段时间，给设备/网络恢复时间（指数退避）
                backoff = retry_backoff * retry_times
                logging.info(f"⏳ {backoff} 秒后重试（第 {retry_times + 1} 次）...")
                time.sleep(backoff)
            continue

    # 所有重试都失败，记录日志后退出（退出码非 0，便于 cron/日志排查）
    logging.error(f"❌ 任务在 {RETRY_TIMES_LIMIT} 次重试后仍然失败，程序退出。")
    sys.exit(1)


def logger_init(level: str):
    logger = logging.getLogger()
    logger.setLevel(level.strip().strip('\'" '))  # 兼容 .env 中带引号和空格的 LOG_LEVEL
    # 清除已有 handler（避免 basicConfig 自动添加的默认 handler 导致日志重复）
    logger.handlers.clear()
    logging.getLogger("urllib3").setLevel(logging.CRITICAL)
    format = logging.Formatter("%(asctime)s  [%(levelname)-8s] ---- %(message)s", "%Y-%m-%d %H:%M:%S")
    sh = logging.StreamHandler(stream=sys.stdout)
    sh.setFormatter(format)
    logger.addHandler(sh)


if __name__ == "__main__":
    main()