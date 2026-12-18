"""Общие функции для URL: нормализация и лексические признаки.
Эту же логику потом повторим в JavaScript в расширении браузера."""
import math
import re
from collections import Counter
from urllib.parse import urlsplit

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SUSPICIOUS_WORDS = ["login", "verify", "account", "update", "secure", "bank", "signin",
                    "password", "confirm", "webscr", "ebayisapi", "wallet", "free", "bonus"]


def normalize_url(url: str) -> str:
    u = url.strip().lower()
    u = re.sub(r"^[a-z][a-z0-9+.-]*://", "", u)
    if u.startswith("www."):
        u = u[4:]
    return _idna_host(u).rstrip("/")


_HOST_END = re.compile(r"[/?#]")


def _idna_host(u: str) -> str:
    """Имя сайта с не-латинскими буквами (pаypal.com с кириллической «а», сайт.рф) переводим в punycode
    (xn--…), как его видит браузер в адресе вкладки. Модель кодирует только ASCII, и без этого любая
    кириллическая буква превращалась бы в один и тот же «прочий» символ."""
    m = _HOST_END.search(u)
    host, rest = (u[:m.start()], u[m.start():]) if m else (u, "")
    if host.isascii():
        return u
    hp, _, port = host.partition(":")
    try:
        hp = ".".join(p.encode("idna").decode("ascii") if not p.isascii() else p for p in hp.split("."))
    except UnicodeError:
        return u
    return hp + (":" + port if port else "") + rest


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


FEATURE_NAMES = [
    "len", "host_len", "path_len", "query_len", "n_dots", "n_hyphens", "n_underscores",
    "n_slashes", "n_digits", "digit_ratio", "n_special", "n_at", "n_eq", "n_qm", "n_amp",
    "n_percent", "n_subdomains", "is_ip", "tld_len", "has_port", "entropy",
    "host_entropy", "n_susp_words", "longest_token", "has_punycode",
]


def url_features(norm_url: str) -> list:
    """norm_url — уже нормализованный URL (без схемы и www.)."""
    try:
        parts = urlsplit("http://" + norm_url)
    except ValueError:  # битые скобки «[» / «]» (urlsplit считает это IPv6) — убираем их
        parts = urlsplit("http://" + norm_url.replace("[", "").replace("]", ""))
    host = parts.hostname or ""
    path, query = parts.path, parts.query
    tokens = re.split(r"[./?=&_\-:]", norm_url)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    n_digits = sum(ch.isdigit() for ch in norm_url)
    try:
        has_port = int(parts.port is not None)
    except ValueError:
        has_port = 1
    return [
        len(norm_url), len(host), len(path), len(query),
        norm_url.count("."), norm_url.count("-"), norm_url.count("_"), norm_url.count("/"),
        n_digits, n_digits / max(len(norm_url), 1),
        sum(not ch.isalnum() for ch in norm_url), norm_url.count("@"), norm_url.count("="),
        norm_url.count("?"), norm_url.count("&"), norm_url.count("%"),
        max(host.count(".") - 1, 0), int(bool(IP_RE.match(host))), len(tld), has_port,
        _entropy(norm_url), _entropy(host),
        sum(w in norm_url for w in SUSPICIOUS_WORDS),
        max((len(t) for t in tokens), default=0), int("xn--" in host),
    ]
