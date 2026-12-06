import typing as typ
import os
import logging
import requests


class PushplusNotify(typ.NamedTuple):

    def __call__(self, user_id, balance):
        BALANCE = float(os.getenv("BALANCE", 10.0))
        logging.info(f"检查电费余额。当余额低于 {BALANCE} 元时，将发送通知")
        if balance < BALANCE :
            PUSHPLUS_TOKEN = os.getenv("PUSHPLUS_TOKEN").split(",")
            for token in PUSHPLUS_TOKEN:
                title = "电费余额{balance}"
                content = (f"您的当前电费余额为：{balance}元，请及时充值。" )
                url = ("http://www.pushplus.plus/send?token="+ token+ "&title="+ title+ "&content="+ content)
                resp = requests.get(url)
                logging.info(
                    f"当前余额 {balance} 元低于 {BALANCE} 元，已发送通知，请注意查收并及时充值。"
                )
                return resp.status_code == 200
        return False


class UrlPushNotify(typ.NamedTuple):
    """适配 POST JSON Webhook：
    Headers: {"Authorization": "你的token", "Content-Type": "application/json"}
    Body: {"title": "...", "content": "..."}
    """

    def __call__(self, user_id, balance):
        BALANCE = float(os.getenv("BALANCE", 10.0))
        logging.info(f"检查电费余额。当余额低于 {BALANCE} 元时，将发送通知")
        if balance >= BALANCE:
            return False

        url = os.getenv("PUSH_URL", "https://wx.hyhgttre.dpdns.org/wxsend")
        # 兼容多种 Token 变量名，优先 PUSH_TOKEN
        token = (
            os.getenv("PUSH_TOKEN", "").strip()
            or os.getenv("WX_TOKEN", "").strip()
            or os.getenv("WX_TOKEN_KEY", "").strip()
        )
        if not token:
            logging.error("未配置 PUSH_TOKEN，无法发送 Webhook 通知")
            return False

        title = "电费余额{balance}"
        content = f"您的当前电费余额为：{balance}元，请及时充值。"

        headers = {
            "Authorization": token,
            "Content-Type": "application/json",
        }
        body = {
            "title": title,
            "content": content,
        }

        try:
            resp = requests.post(url, headers=headers, json=body, timeout=15)
            logging.info(
                f"用户 {user_id} 当前余额 {balance} 元低于 {BALANCE} 元，"
                f"Webhook推送状态[{resp.status_code}]: {resp.text[:200]}"
            )
            return resp.status_code == 200
        except Exception as e:
            logging.error(f"Webhook 推送失败: {e}")
            return False
