"""点击验证码 LLM 解算器 (带坐标防呆校验)"""

import base64
import io
import json
import logging
import os
import re
from typing import List, Optional, Tuple

import requests
from PIL import Image
from openai import OpenAI

import const

logger = logging.getLogger(__name__)


class ClickCaptchaSolver:
    def __init__(self, api_key=None, model=None, base_url=None):
        self.api_key = api_key or os.getenv('LLM_API_KEY') or const.LLM_API_KEY
        self.model = model or os.getenv('LLM_MODEL') or const.LLM_MODEL
        self.base_url = base_url or os.getenv('LLM_BASE_URL') or const.LLM_BASE_URL
        self._client: Optional[OpenAI] = None

    @property
    def client(self) -> OpenAI:
        if self._client is None:
            self._client = OpenAI(base_url=self.base_url, api_key=self.api_key)
        return self._client

    def solve(self, ref_url: str, main_url: str, main_width: int, main_height: int) -> List[Tuple[int, int]]:
        ref_raw = self._download(ref_url)
        if not ref_raw: return []
        icon_uris = self._split_strip(ref_raw)
        if len(icon_uris) < 3: return []

        main_raw = self._download(main_url)
        if not main_raw: return []
        main_uri = "data:image/png;base64," + base64.b64encode(main_raw).decode("ascii")

        coords = self._find_all_icons(icon_uris, main_uri, main_width, main_height)
        if len(coords) < 3: return []

        if not self._check_coords_sanity(coords, main_width, main_height):
            logger.warning(f"首次返回的坐标异常（共线或聚集）: {coords}，触发重试")
            retry_hint = f"你上一轮输出的坐标是 {coords}，严重违反了常识：三个点不能挤在一条线上或重叠。请重新观察主图。"
            coords = self._find_all_icons(icon_uris, main_uri, main_width, main_height, extra_hint=retry_hint)
            if len(coords) < 3 or not self._check_coords_sanity(coords, main_width, main_height):
                return []

        return [(max(0, min(int(x), main_width - 1)), max(0, min(int(y), main_height - 1))) for x, y in coords]

    def _check_coords_sanity(self, coords: List[Tuple[int, int]], w: int, h: int) -> bool:
        if len(coords) < 3: return False
        xs = [c[0] for c in coords]
        ys = [c[1] for c in coords]
        span_x = max(xs) - min(xs)
        span_y = max(ys) - min(ys)
        if span_x < w * 0.05 or span_y < h * 0.05: return False
        if span_x < w * 0.1 and span_y < h * 0.1: return False
        min_dist = min(w, h) * 0.10
        for i in range(3):
            for j in range(i + 1, 3):
                dist = ((xs[i] - xs[j]) ** 2 + (ys[i] - ys[j]) ** 2) ** 0.5
                if dist < min_dist: return False
        return True

    def _download(self, url: str) -> Optional[bytes]:
        try:
            if url.startswith("data:"):
                _, encoded = url.split(",", 1)
                return base64.b64decode(encoded)
            resp = requests.get(url, timeout=15)
            return resp.content if resp.status_code == 200 else None
        except Exception:
            return None

    def _split_strip(self, raw: bytes) -> List[str]:
        try:
            img = Image.open(io.BytesIO(raw))
            w, h = img.size
            part_w = w // 3
            uris = []
            for i in range(3):
                icon = img.crop((i * part_w, 0, (i + 1) * part_w if i < 2 else w, h))
                icon = icon.resize((icon.width * 3, icon.height * 3), Image.LANCZOS)
                buf = io.BytesIO()
                icon.save(buf, format="PNG")
                uris.append("data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii"))
            return uris
        except Exception:
            return []

    def _find_all_icons(self, icon_uris: List[str], main_uri: str, main_width: int, main_height: int, extra_hint: str = "") -> List[Tuple[int, int]]:
        prompt = (
            f"这是一个点击验证码任务。大图尺寸为 {main_width}×{main_height} 像素。\n"
            "要求：你需要在大图中找到与参考图标 A、B、C 完全匹配的3个目标，并输出它们的中心坐标。\n\n"
            "【严格匹配规则】\n"
            "1. 必须严格比对轮廓。特别注意空心/实心的区别。\n"
            "2. 如果图标内部包含文字或数字（例如数字 4），必须完全一致。\n"
            "3. **注意空间分布**：真实的三个图标分布在大图的不同位置，绝对不会在一条垂直线上，也不会重叠。\n\n"
            "【输出格式】只输出 JSON：{\"coords\":[[xA,yA],[xB,yB],[xC,yC]]}，比例坐标 0~1。"
        )
        if extra_hint: prompt += f"\n\n【上一次错误】\n{extra_hint}"

        content = []
        for i, uri in enumerate(icon_uris[:3]):
            content.append({"type": "image_url", "image_url": {"url": uri}})
            content.append({"type": "text", "text": f"参考图标{['A','B','C'][i]}"})
        content.append({"type": "image_url", "image_url": {"url": main_uri}})
        content.append({"type": "text", "text": prompt})

        try:
            temp = 0.8 if extra_hint else 0.2
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "system", "content": "Output valid JSON only."}, {"role": "user", "content": content}],
                max_tokens=1024,
                temperature=temp,
                response_format={"type": "json_object"},
                extra_body={"thinking": {"type": "disabled"}},
            )
            output = response.choices[0].message.content or ""
            return self._parse_coordinates(output, main_width, main_height)
        except Exception as e:
            raise RuntimeError(f"LLM 调用失败: {e}") from e

    def _parse_coordinates(self, text: str, main_width: int, main_height: int) -> List[Tuple[int, int]]:
        match = re.search(r'\{.*"coords"\s*:\s*\[.*?\]\s*\}', text, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group())
                result = []
                for x, y in data["coords"]:
                    x, y = float(x), float(y)
                    if max(x, y) <= 1.5:
                        result.append((round(x * main_width), round(y * main_height)))
                    else:
                        result.append((round(x), round(y)))
                return result
            except Exception: pass
        return []
