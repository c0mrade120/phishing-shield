"""Почтовый сторож (1.16): ссылки письма и QR-коды в картинках.

* links_check — каждая ссылка письма (обёртки почты и соцсетей снимаются без сети) проверяется моделью адресов
  (common/url_verdict.verdict: белый список + нейросеть + правило брендов). В интернет ничего не уходит.
* qr_links — QR-коды во вложенных и встроенных картинках (квишинг: письмо-картинка «отсканируйте код»)
  распознаются локально OpenCV; найденные адреса проверяются так же, как обычные ссылки.
"""
import re

from common.link_expand import unwrap
from common.sender_check import regdom, same_owner

MAX_LINKS = 20
MAX_IMAGES = 6


def qr_from_images(images: list) -> list:
    """images: [bytes] — содержимое картинок. Возвращает расшифрованные строки QR-кодов."""
    if not images:
        return []
    try:
        import cv2
        import numpy as np
    except ImportError:
        return []
    det = cv2.QRCodeDetector()
    out = []
    for b in images[:MAX_IMAGES]:
        try:
            img = cv2.imdecode(np.frombuffer(b, np.uint8), cv2.IMREAD_GRAYSCALE)
            if img is None or min(img.shape[:2]) < 21:
                continue
            if max(img.shape[:2]) > 2000:                      # большие картинки уменьшаем — так быстрее
                k = 2000 / max(img.shape[:2])
                img = cv2.resize(img, None, fx=k, fy=k)
            ok, texts, _, _ = det.detectAndDecodeMulti(img)
            if ok:
                out += [t for t in texts if t]
            else:
                t, _, _ = det.detectAndDecode(img)
                if t:
                    out.append(t)
        except Exception:  # noqa: BLE001  битая картинка не должна ломать разбор письма
            continue
    return out


URL_RE = re.compile(r"^(https?://|www\.)\S+$", re.I)


def links_check(links: list, sender_dom: str) -> list:
    """[{url, domain, level, p, why}] для ссылок на чужие сайты (не на домен отправителя и его бренд)."""
    from common.url_verdict import verdict
    seen, out = set(), []
    for href in links or []:
        href = str(href).strip()
        if href.lower().startswith("www."):
            href = "https://" + href
        if not href.lower().startswith(("http://", "https://")):
            continue
        real = unwrap(href)
        d = regdom(re.sub(r"^https?://", "", real).split("/")[0].split("?")[0])
        if not d or d in seen or (sender_dom and same_owner(d, sender_dom)):
            continue
        seen.add(d)
        try:
            v = verdict(real)
        except Exception:  # noqa: BLE001
            continue
        out.append({"url": real[:300], "domain": d, "level": v["level"], "p": round(float(v["p"]), 3), "why": v["why"]})
        if len(seen) >= MAX_LINKS:
            break
    return out
