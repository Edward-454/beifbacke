"""Playwright-based captcha solving for 95598 Tencent captcha.

Key differences from Selenium version:
- Uses Playwright locators instead of Selenium find_element
- Page.wait_for_selector() instead of WebDriverWait
- Mouse actions via page.mouse instead of ActionChains
- No CDP stealth needed (handled at context level in data_fetcher)

容器环境注意:
- 所有 page.* 调用都用 try/except 包裹, 避免网络/渲染抖动导致异常逃逸
- 点击后短 sleep 让 SDK 有事件处理窗口
- 判定通过用 "连续 N 次不可见" 而非单次, 避免验证中误判

腾讯点击验证码时序注意:
- 满点后 SDK 会自动提交, 实测需 5~15s
- 提交期间绝不能点 confirm / 补点, 否则会打断自动提交, 服务端判定失败
- 服务端若在 1~2s 内明确返回失败, 大概率是点击过快 / 命中风控 (而非坐标完全错误),
  此时直接刷新重新识别 (同坐标重试纯属浪费 5~8s)
- 因此: 先长轮询 -> 明确失败立即刷新 -> 超时才 jitter -> 最后 confirm
"""

import io
import logging
import random
import re
import time
from typing import List, Optional, Tuple

import requests
from PIL import Image
from playwright.sync_api import Page

from click_captcha_solver import ClickCaptchaSolver

logger = logging.getLogger(__name__)

TENCENT_SELECTORS = {
    "content": "#tCaptchaDyContent",
    "header_answer_img": ".tencent-captcha-dy__header-answer img",
    "point_area": ".tencent-captcha-dy__point-area",
    "click_type_wrap": ".tencent-captcha-dy__click-type-wrap",
    "image_area": ".tencent-captcha-dy__verify-bg-img",
    "verify_bg_img": ".tencent-captcha-dy__verify-bg-img",
    "verify_bg": ".tencent-captcha-dy__verify-bg",
    "refresh_btn": ".tencent-captcha-dy__footer-icon--refresh",
    "confirm_btn": ".tencent-captcha-dy__verify-confirm-btn",
    "slider_area": ".tencent-captcha-dy__verify-slider-area",
    "slider_groove": ".tencent-captcha-dy__slider-groove",
    "slider_block": ".tencent-captcha-dy__slider-block",
    "slider_bg_img": ".tencent-captcha-dy__slider-bg-img",
}

_WIDGET_SELECTORS = [
    ".tencent-captcha-dy__warp",
    ".tencent-captcha-dy__wrapper",
    ".tencent-captcha__wrapper",
    ".tencent-captcha-dy__body-wrap",
    "#tCaptchaDyContent",
]

# 服务端返回的失败信号（提前退出轮询用）
_FAIL_SIGNALS = ["验证失败", "请重试", "请重新", "验证错误", "验证超时", "验证未通过"]


# ======================================================================
# 主入口
# ======================================================================

def solve_captcha_in_browser(page: Page,
                             timeout: int = 15,
                             max_retries: int = 5,
                             selectors: dict = None,
                             solver: ClickCaptchaSolver = None) -> bool:
    """Handle captcha in Playwright browser. Returns True on success."""
    selectors = selectors or TENCENT_SELECTORS
    solver = solver or ClickCaptchaSolver()

    for attempt in range(max_retries):
        logger.info(f"Captcha attempt {attempt + 1}/{max_retries}")

        if _has_rk001(page):
            logger.error("Detected RK001 risk-control response; stop captcha handling.")
            return False

        if not _wait_for_captcha(page, timeout):
            logger.warning("Captcha did not appear")
            continue

        captcha_type = _detect_captcha_type_js(page)
        logger.info(f"Captcha type: {captcha_type}")

        # ---------------- Slider ----------------
        if captcha_type == "slider":
            if _solve_slider(page, selectors):
                logger.info("Slider solved!")
                return True
            _refresh_captcha(page, selectors)
            time.sleep(2)
            continue

        # ---------------- 非 click 类型，尝试刷新 ----------------
        if captcha_type != "click":
            for refresh_i in range(5):
                logger.info(f"Got {captcha_type}, refreshing ({refresh_i + 1}/5)...")
                _refresh_captcha(page, selectors)
                time.sleep(2)
                captcha_type = _detect_captcha_type_js(page)
                logger.info(f"After refresh: {captcha_type}")
                if captcha_type == "click":
                    break
                if captcha_type == "slider":
                    if _solve_slider(page, selectors):
                        return True
            if captcha_type != "click":
                continue

        # ---------------- 提取图片 URL ----------------
        ref_url = _extract_ref_url(page, selectors)
        main_url, main_size = _extract_main_url(page, selectors)

        if not ref_url or not main_url or not main_size:
            logger.warning("Failed to extract captcha image URLs, refreshing...")
            _refresh_captcha(page, selectors)
            time.sleep(1)
            continue

        logger.info(f"Main image size={main_size}")

        # ---------------- 调用 LLM ----------------
        coords = solver.solve(ref_url, main_url, main_size[0], main_size[1])
        if not coords or len(coords) < 2:
            logger.warning(f"LLM returned only {len(coords)} coords, refreshing...")
            _refresh_captcha(page, selectors)
            time.sleep(1)
            continue
        logger.info(f"LLM coords: {coords}")

        # ---------------- 坐标硬校验（拒绝贴边坐标） ----------------
        if not _validate_coords(coords, main_size[0], main_size[1]):
            logger.warning(f"LLM coords touch image edge: {coords}, refreshing...")
            _refresh_captcha(page, selectors)
            time.sleep(1)
            continue

        # ---------------- 定位主图元素 ----------------
        expected_aspect = main_size[0] / main_size[1] if main_size[1] > 0 else 1.0
        image_el = _find_main_image_element(page, selectors, expected_aspect)
        if image_el is None:
            logger.error("Cannot find main image element")
            continue

        box = image_el.bounding_box()
        if box is None:
            continue
        rect = {"x": box["x"], "y": box["y"], "w": box["width"], "h": box["height"]}

        scale_x = rect["w"] / main_size[0]
        scale_y = rect["h"] / main_size[1]
        logger.info(f"Image region: rect={rect}, scale=({scale_x:.3f}, {scale_y:.3f})")

        # ==============================================================
        # 阶段 1：按 LLM 坐标点击（无抖动）
        # ==============================================================
        _click_coords(page, rect, scale_x, scale_y, coords, jitter=0.0)
        time.sleep(0.6)

        # ---------------- 长轮询自动提交（三态） ----------------
        status = _poll_auto_submit(page, max_wait=12.0)

        if status == "passed":
            logger.info("Captcha auto-passed after clicks (no confirm needed)")
            return True

        if status == "failed":
            logger.info("Server rejected explicitly -> refresh (skip confirm/jitter)")
            _refresh_captcha(page, selectors)
            time.sleep(1)
            continue

        # status == "timeout"：状态未知，继续尝试
        if _poll_result(page, max_wait=5.0):
            logger.info("Captcha passed (server-side confirmed)")
            return True

        # ==============================================================
        # 阶段 2：jitter 重试（仅 timeout 且无明确失败信号时启用）
        # ==============================================================
        if not _has_fail_signal(page):
            logger.info("No explicit failure; retrying same coords with micro-jitter (save LLM token)")
            _click_coords(page, rect, scale_x, scale_y, coords, jitter=3.0)
            time.sleep(0.6)

            status2 = _poll_auto_submit(page, max_wait=12.0)
            if status2 == "passed":
                logger.info("Captcha auto-passed on jitter retry!")
                return True
            if status2 == "failed":
                logger.info("Server rejected jitter retry -> refresh")
                _refresh_captcha(page, selectors)
                time.sleep(1)
                continue

        # ==============================================================
        # 阶段 3：confirm 兜底（不补点）
        # ==============================================================
        confirm_sel = selectors.get("confirm_btn")
        if confirm_sel:
            confirm_status = _click_confirm_if_ready(page, confirm_sel)
            if confirm_status == "passed":
                logger.info("Captcha passed (auto, before confirm)!")
                return True
            if confirm_status == "clicked":
                if _poll_result(page, max_wait=20):
                    logger.info("Captcha passed after confirm!")
                    return True

        # ---------------- 失败处理 ----------------
        logger.info("Not passed, refreshing...")
        if _has_rk001(page):
            logger.error("Detected RK001 after captcha attempt; stop.")
            return False
        _refresh_captcha(page, selectors)
        time.sleep(1)

    logger.error("All captcha retries failed")
    return False


# ======================================================================
# 点击辅助
# ======================================================================

def _validate_coords(coords, img_w, img_h, margin_ratio=0.05):
    """拒绝贴边坐标（腾讯点选字符几乎不会在图片最外 5% 区域）。"""
    mx, my = img_w * margin_ratio, img_h * margin_ratio
    for cx, cy in coords:
        if cx < mx or cx > img_w - mx or cy < my or cy > img_h - my:
            return False
    return True


def _click_coords(page: Page, rect: dict, scale_x: float, scale_y: float,
                  coords: List[Tuple[float, float]], jitter: float = 0.0):
    """改进的拟人化点击：先移动鼠标，并加大点击间隔，防止触发腾讯风控。

    jitter > 0 时对图片坐标系下的 (cx, cy) 施加 ±jitter 像素随机抖动，
    用于"同一份坐标二次点击"以容忍 1~3px 的识别/点击偏移。
    """
    for i, (cx, cy) in enumerate(coords[:3]):
        if jitter > 0:
            cx = cx + random.uniform(-jitter, jitter)
            cy = cy + random.uniform(-jitter, jitter)

        px = rect["x"] + cx * scale_x
        py = rect["y"] + cy * scale_y
        logger.info(f"Click #{i + 1}: pixel=({cx:.0f},{cy:.0f}) -> screen=({px:.1f},{py:.1f})")

        try:
            # 关键修改：先 move 模拟人手移动，微停顿后再 click，防止瞬移被拦截
            page.mouse.move(px, py)
            time.sleep(random.uniform(0.1, 0.25))
            page.mouse.click(px, py)
        except Exception as e:
            logger.warning(f"Click #{i + 1} failed: {e}")

        # 关键修改：拉长点击间隔（0.6~1.2秒），给风控引擎充足的人类行为时间
        time.sleep(random.uniform(0.6, 1.2))


# ======================================================================
# 确认按钮 + 轮询辅助
# ======================================================================

def _has_fail_signal(page: Page) -> bool:
    """关键修改：只检测可见的报错文案，防止读到 DOM 里残留的隐藏错误。"""
    try:
        return bool(page.evaluate("""(signals) => {
            const content = document.querySelector("#tCaptchaDyContent");
            if (!content) return false;
            const els = content.querySelectorAll('*');
            for (let i = 0; i < els.length; i++) {
                const el = els[i];
                if (el.children.length > 0) continue; // 只看叶子节点
                const style = window.getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;
                const text = (el.textContent || '').trim();
                if (text && signals.some(s => text.includes(s))) {
                    return true;
                }
            }
            return false;
        }""", _FAIL_SIGNALS))
    except Exception:
        return False


def _is_button_ready(page: Page, sel: str) -> bool:
    """检查按钮是否可见且 enabled（排除 disabled 属性/class/pointer-events）。"""
    try:
        return bool(page.evaluate("""(sel) => {
            const el = document.querySelector(sel);
            if (!el) return false;
            const style = getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden') return false;
            if (Number(style.opacity) === 0) return false;
            if (style.pointerEvents === 'none') return false;
            if (el.disabled) return false;
            if (el.getAttribute('disabled') !== null) return false;
            const cls = el.className || '';
            if (typeof cls === 'string' &&
                (cls.indexOf('disabled') >= 0 || cls.indexOf('is-disabled') >= 0)) {
                return false;
            }
            const r = el.getBoundingClientRect();
            if (r.width < 10 || r.height < 10) return false;
            return true;
        }""", sel))
    except Exception:
        return False


def _click_confirm_if_ready(page: Page, confirm_sel: str,
                            max_wait: float = 4.0) -> str:
    """等待确认按钮可用并点击。

    注意：不做"1.2s 后补点"—— confirm 不可用通常是 SDK 还在后台自动提交，
    此时补点会被当成额外点击导致点数超限，服务端直接判失败。

    返回:
      "passed"   - 等待期间已自动通过（不需要点确认）
      "clicked"  - 成功点击了确认按钮
      "disabled" - 等待结束按钮仍不可用（可能后续自动提交，交给 _poll_result）
      "failed"   - 点击过程抛异常
    """
    deadline = time.time() + max_wait
    while time.time() < deadline:
        if _check_passed(page):
            return "passed"
        if _is_button_ready(page, confirm_sel):
            try:
                page.click(confirm_sel, timeout=2000)
                logger.info("Clicked confirm button")
                return "clicked"
            except Exception as e:
                logger.warning(f"Confirm click failed: {e}")
                return "failed"
        time.sleep(0.2)

    if _check_passed(page):
        return "passed"
    logger.info("Confirm button still disabled after wait")
    return "disabled"


def _poll_auto_submit(page: Page, max_wait: float = 12.0) -> str:
    """点击后轮询：腾讯点击验证码满点后 SDK 会自动提交。

    实测需要 5~15s；期间绝不点 confirm / 补点，否则会打断自动提交。
    服务端在 1~2s 内明确返回失败时立即退出（随后立即刷新，不浪费 LLM）。

    Returns:
        "passed"  - 已通过
        "failed"  - 服务端明确返回失败
        "timeout" - 等待超时，状态未知
    """
    deadline = time.time() + max_wait
    while time.time() < deadline:
        if _check_passed(page):
            return "passed"
        if _has_fail_signal(page):
            logger.info("Explicit fail signal during auto-submit wait, break early")
            return "failed"
        time.sleep(0.3)
    return "timeout"


def _poll_result(page: Page, max_wait: float = 20.0) -> bool:
    """轮询验证结果。

    通过条件（任一）：
      - URL 离开 /login
      - body 出现 "登录成功/验证成功"
      - #tCaptchaDyContent 连续 3 次不可见

    失败信号（提前退出）：
      - captcha 容器内出现"验证失败/请重试/..."等
    """
    missing_count = 0
    deadline = time.time() + max_wait

    while time.time() < deadline:
        try:
            from urllib.parse import urlparse
            if "/login" not in urlparse(page.url).path:
                return True
            body_text = page.text_content("body") or ""
            if any(kw in body_text for kw in ["登录成功", "验证成功"]):
                return True
        except Exception:
            pass

        if _has_fail_signal(page):
            logger.info("Server reported failure, break early")
            return False

        try:
            el = page.query_selector("#tCaptchaDyContent")
            visible = el is not None and el.is_visible()
        except Exception:
            visible = False

        if not visible:
            missing_count += 1
            if missing_count >= 3:
                return True
        else:
            missing_count = 0

        time.sleep(0.4)

    return False


# ======================================================================
# Slider captcha（保持不变）
# ======================================================================

def _solve_slider(page: Page, selectors: dict) -> bool:
    """Solve slider captcha using LLM."""
    bg_el = page.query_selector(selectors["slider_bg_img"])
    if bg_el is None:
        bg_el = page.query_selector(selectors["verify_bg_img"])
    if bg_el is None:
        return False

    bg_url = None
    tag = (bg_el.evaluate("el => el.tagName") or "").lower() if bg_el else ""
    if tag == "img":
        bg_url = bg_el.get_attribute("src") or ""
    if not bg_url or not bg_url.startswith("http"):
        style = (bg_el.get_attribute("style") or "") if bg_el else ""
        m = re.search(r'url\(["\']?(https?://[^"\')\s]+)["\']?\)', style)
        if m:
            bg_url = m.group(1)

    if not bg_url:
        try:
            bg_bytes = bg_el.screenshot()
            import base64
            bg_url = "data:image/png;base64," + base64.b64encode(bg_bytes).decode()
        except Exception:
            return False

    groove = page.query_selector(selectors["slider_groove"])
    slider_block = page.query_selector(selectors["slider_block"])
    if groove is None or slider_block is None:
        return False

    groove_box = groove.bounding_box()
    if groove_box is None:
        return False
    groove_width = groove_box["width"]

    block_box = slider_block.bounding_box()
    if block_box is None:
        return False

    try:
        import base64
        from openai import OpenAI
        import const

        client = OpenAI(base_url=const.LLM_BASE_URL, api_key=const.LLM_API_KEY)

        if bg_url.startswith("http"):
            resp = requests.get(bg_url, timeout=15)
            bg_data = resp.content
        elif bg_url.startswith("data:"):
            _, encoded = bg_url.split(",", 1)
            bg_data = base64.b64decode(encoded)
        else:
            return False

        bg_uri = "data:image/png;base64," + base64.b64encode(bg_data).decode()
        img = Image.open(io.BytesIO(bg_data))
        bg_w, bg_h = img.size

        response = client.chat.completions.create(
            model=const.LLM_MODEL,
            messages=[{
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": bg_uri}},
                    {"type": "text", "text": (
                        f"This is a slider captcha background ({bg_w}x{bg_h} px).\n"
                        "Find the gap and return the X ratio (0~1) of its left edge.\n"
                        "Output format (single number): 0.XX"
                    )},
                ],
            }],
            max_tokens=50,
        )

        output = response.choices[0].message.content or ""
        logger.info(f"Slider LLM response: {output[:100]}")
        nums = re.findall(r'(\d+\.?\d*)', output)
        if not nums:
            return False
        ratio = float(nums[0])
        if ratio > 1.5:
            ratio = ratio / bg_w
        ratio = max(0.0, min(1.0, ratio))

        track_width = groove_width - block_box["width"]
        drag_distance = int(ratio * track_width)
        drag_distance = max(10, min(drag_distance, track_width))
        logger.info(f"Drag distance: {drag_distance}px")

        start_x = block_box["x"] + block_box["width"] / 2
        start_y = block_box["y"] + block_box["height"] / 2
        page.mouse.move(start_x, start_y)
        page.mouse.down()

        segments = random.randint(3, 5)
        remaining = drag_distance
        for _ in range(segments - 1):
            step = random.randint(int(remaining * 0.2), int(remaining * 0.5))
            remaining -= step
            page.mouse.move(start_x + drag_distance - remaining,
                            start_y + random.randint(-1, 1), steps=1)
            time.sleep(random.uniform(0.02, 0.08))

        page.mouse.move(start_x + drag_distance, start_y + random.randint(-1, 1), steps=1)
        time.sleep(random.uniform(0.1, 0.2))
        page.mouse.up()

        time.sleep(2)
        return _check_passed(page)

    except Exception as e:
        logger.error(f"Slider solve error: {e}")
        raise RuntimeError(f"LLM 调用失败: {e}") from e


# ======================================================================
# Image URL extraction
# ======================================================================

def _extract_ref_url(page: Page, selectors: dict) -> Optional[str]:
    el = page.query_selector(selectors["header_answer_img"])
    if el is None:
        return None
    return el.get_attribute("src") or None


def _extract_main_url(page: Page, selectors: dict) -> Tuple[Optional[str], Optional[Tuple[int, int]]]:
    for sel in ["verify_bg_img", "point_area", "click_type_wrap", "verify_bg"]:
        el = page.query_selector(selectors[sel])
        if el is None:
            continue

        tag = (el.evaluate("el => el.tagName") or "").lower()
        if tag == "img":
            src = el.get_attribute("src") or ""
            if src:
                size = _get_image_size_from_url(src)
                return src, size

        style = el.get_attribute("style") or ""
        url_match = re.search(r'url\(["\']?(https?://[^"\')\s]+)["\']?\)', style)
        if url_match:
            url = url_match.group(1)
            size = _get_image_size_from_url(url)
            return url, size

    return None, None


def _get_image_size_from_url(url: str) -> Optional[Tuple[int, int]]:
    if not url or not url.startswith("http"):
        return None
    try:
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            img = Image.open(io.BytesIO(resp.content))
            return img.size
    except Exception:
        pass
    return None


# ======================================================================
# Captcha type detection
# ======================================================================

def _detect_captcha_type_js(page: Page) -> str:
    """Detect only visible Tencent captcha widgets using Playwright evaluate."""
    try:
        result = page.evaluate("""() => {
            function isVisible(el) {
                if (!el) return false;
                var style = window.getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') return false;
                if (Number(style.opacity) === 0) return false;
                var r = el.getBoundingClientRect();
                if (r.width < 20 || r.height < 20) return false;
                if (r.bottom <= 0 || r.right <= 0) return false;
                if (r.top < -500 || r.left < -500) return false;
                if (r.top > window.innerHeight + 500) return false;
                return true;
            }
            function visibleEls(sel) {
                return Array.from(document.querySelectorAll(sel)).filter(isVisible);
            }
            function textOf(sel) {
                var els = visibleEls(sel);
                for (var i = 0; i < els.length; i++) {
                    var text = (els[i].textContent || els[i].innerText || '').trim();
                    if (text) return text;
                }
                return '';
            }
            function exists(sel) {
                return visibleEls(sel).length > 0;
            }
            function hasRenderableImage(sel) {
                var els = visibleEls(sel);
                for (var i = 0; i < els.length; i++) {
                    var r = els[i].getBoundingClientRect();
                    var src = els[i].getAttribute('src') || '';
                    var style = els[i].getAttribute('style') || '';
                    if (r.width >= 80 && r.height >= 60 && (src || /url\\(/.test(style))) {
                        if (els[i].tagName === 'IMG') {
                            if (els[i].naturalWidth > 0 && els[i].naturalHeight > 0) return true;
                            if (src && src.startsWith('http')) return true;
                        } else {
                            return true;
                        }
                    }
                }
                return false;
            }

            var prompt = textOf('.tencent-captcha-dy__header-text') ||
                         textOf('.tencent-captcha-dy__question') ||
                         textOf('.tencent-captcha-dy__title') || '';

            var hasClickImage = hasRenderableImage('.tencent-captcha-dy__verify-bg-img') ||
                                hasRenderableImage('.tencent-captcha-dy__point-area') ||
                                hasRenderableImage('.tencent-captcha-dy__click-type-wrap') ||
                                exists('.tencent-captcha-dy__header-answer img');
            var hasClickPrompt = /依次点击|顺序点击|点击下图|文字点选|请点击|click/i.test(prompt);
            if (hasClickImage && (hasClickPrompt ||
                exists('.tencent-captcha-dy__click-word') ||
                exists('.tencent-captcha-dy__point-area') ||
                exists('.tencent-captcha-dy__header-answer'))) {
                return 'click';
            }

            var hasSlider = exists('.tencent-captcha-dy__slider-groove') &&
                            exists('.tencent-captcha-dy__slider-block') &&
                            (hasRenderableImage('.tencent-captcha-dy__slider-bg-img') ||
                             hasRenderableImage('.tencent-captcha-dy__verify-bg-img'));
            if (hasSlider && /拖动|拼图|滑块|slide/i.test(prompt)) return 'slider';

            if (hasClickImage) return 'click';
            if (hasSlider) return 'slider';

            return 'unknown';
        }""")
        return result or "unknown"
    except Exception:
        pass
    return "unknown"


def _wait_for_captcha(page: Page, timeout: int) -> bool:
    """Wait for a VISIBLE captcha widget (not just DOM-attached)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _has_visible_captcha_widget(page):
            return True
        time.sleep(0.5)
    return False


def _has_visible_captcha_widget(page: Page) -> bool:
    """Check if any captcha widget is truly visible (not off-screen or hidden)."""
    try:
        return page.evaluate("""(selectors) => {
            function isVisible(el) {
                if (!el) return false;
                var style = window.getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') return false;
                if (Number(style.opacity) === 0) return false;
                var r = el.getBoundingClientRect();
                if (r.width < 80 || r.height < 80) return false;
                if (r.bottom <= 0 || r.right <= 0) return false;
                if (r.top < -500 || r.left < -500) return false;
                if (r.top > window.innerHeight + 500) return false;
                return true;
            }
            for (var i = 0; i < selectors.length; i++) {
                var els = document.querySelectorAll(selectors[i]);
                for (var j = 0; j < els.length; j++) {
                    if (isVisible(els[j])) return true;
                }
            }
            return false;
        }""", _WIDGET_SELECTORS)
    except Exception:
        return False


def _has_rk001(page: Page) -> bool:
    """Check for RK001 risk-control response in page content."""
    try:
        body_text = page.text_content("body") or ""
        page_source = page.content() or ""
        for keyword in ["RK001", "risk_control", "riskControl"]:
            if keyword in body_text or keyword in page_source:
                return True
    except Exception:
        pass
    return False


def _find_main_image_element(page: Page, selectors: dict,
                             expected_aspect: float = None):
    """Find visible image element for coordinate conversion."""
    best = None
    best_aspect_diff = float('inf')
    for sel in ["verify_bg_img", "image_area", "point_area", "click_type_wrap", "verify_bg"]:
        sel_name = selectors.get(sel)
        if not sel_name:
            continue
        els = page.query_selector_all(sel_name)
        for el in els:
            try:
                box = el.bounding_box()
                if box is None or box["width"] < 80 or box["height"] < 80:
                    continue
                if expected_aspect:
                    aspect = box["width"] / box["height"]
                    diff = abs(aspect - expected_aspect) / expected_aspect
                    if diff < best_aspect_diff:
                        best_aspect_diff = diff
                        best = el
                else:
                    best = el
                    break
            except Exception:
                pass
        if best and not expected_aspect:
            break
    return best


def _check_passed(page: Page) -> bool:
    """Check if captcha has been passed (page navigated away from login).

    保持原语义以兼容 slider；轮询主路径改用 _poll_result 的"连续不可见"判断。
    """
    from urllib.parse import urlparse
    if "/login" not in urlparse(page.url).path:
        return True
    try:
        body_text = page.text_content("body") or ""
        if any(kw in body_text for kw in ["登录成功", "验证成功"]):
            return True
    except Exception:
        pass
    el = page.query_selector("#tCaptchaDyContent")
    if el is None or not el.is_visible():
        time.sleep(1)
        el2 = page.query_selector("#tCaptchaDyContent")
        if el2 is None or not el2.is_visible():
            return True
    return False


def _refresh_captcha(page: Page, selectors: dict):
    """Refresh captcha using multiple strategies."""
    btn = page.query_selector(selectors["refresh_btn"])
    if btn and btn.is_visible():
        btn.click()
        return

    try:
        page.evaluate("""() => {
            var els = document.querySelectorAll('[class*="refresh"], [class*="footer-icon"]');
            for (var i = 0; i < els.length; i++) {
                if (els[i].offsetParent !== null && els[i].getBoundingClientRect().width > 5) {
                    els[i].click();
                    return;
                }
            }
        }""")
    except Exception:
        pass