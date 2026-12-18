"""Личные списки пользователя и журнал исправлений (кнопки «Это ошибка» и «Это фишинг»).

data/user/user_lists.json  — {"trusted": {хост: дата}, "blocked": {хост: дата}}
data/user/feedback.csv     — url, уровень и вероятность модели, метка пользователя, время.
                             Этот файл идёт в дообучение модели адресов (scripts/23_...).
Списки действуют сразу: доверенный сайт больше не блокируется, отмеченный как фишинг блокируется.
Всё хранится только на этом компьютере.
"""
import csv
import json
import threading
import time

from common.paths import ROOT
from common.url_features_v2 import host_of
from common.url_utils import normalize_url

DIR = ROOT / "data" / "user"
LISTS = DIR / "user_lists.json"
FEEDBACK = DIR / "feedback.csv"
_lock = threading.Lock()
_data = None


def _load():
    global _data
    if _data is None:
        try:
            _data = json.loads(LISTS.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _data = {}
        _data.setdefault("trusted", {})
        _data.setdefault("blocked", {})
    return _data


def host_key(url: str) -> str:
    return host_of(normalize_url(url))


def lookup(url: str):
    """'trusted' | 'blocked' | None."""
    h = host_key(url)
    with _lock:
        d = _load()
        if h in d["blocked"]:
            return "blocked"
        if h in d["trusted"]:
            return "trusted"
    return None


def mark(url: str, label: str, level: str = "", p: float = 0.0) -> dict:
    """label: 'safe' (это ошибка, сайту можно доверять), 'phish' (это фишинг), 'reset' (убрать отметку)."""
    if label not in ("safe", "phish", "reset"):
        raise ValueError("label")
    h = host_key(url)
    if not h:
        raise ValueError("url")
    stamp = time.strftime("%Y-%m-%d %H:%M")
    with _lock:
        d = _load()
        d["trusted"].pop(h, None)
        d["blocked"].pop(h, None)
        if label == "safe":
            d["trusted"][h] = stamp
        elif label == "phish":
            d["blocked"][h] = stamp
        DIR.mkdir(parents=True, exist_ok=True)
        LISTS.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
        new = not FEEDBACK.exists()
        with FEEDBACK.open("a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["time", "url", "host", "model_level", "model_p", "user_label"])
            w.writerow([stamp, url[:2000], h, level, round(float(p or 0), 4), label])
        return {"host": h, "label": label, "trusted": len(d["trusted"]), "blocked": len(d["blocked"])}


def status() -> dict:
    with _lock:
        d = _load()
        return {"trusted": sorted(d["trusted"]), "blocked": sorted(d["blocked"])}
