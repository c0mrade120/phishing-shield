"""Признаки URL v2 — всё, что можно один-в-один повторить в JavaScript (расширение).

Зарегистрированный домен считаем по Public Suffix List (tldextract, включая частные
суффиксы вроде github.io / netlify.app): в расширение кладётся тот же список суффиксов.
"""
import math
import re
from collections import Counter
from urllib.parse import urlsplit

import tldextract

# офлайн-экстрактор: PSL из пакета, без сетевых запросов при каждом запуске
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
_EXTRACT_ICANN = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=False)

# ~100 брендов, которые чаще всего подделывают (в т.ч. российские)
BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "office", "outlook", "office365", "onedrive",
    "live", "hotmail", "google", "gmail", "youtube", "facebook", "instagram", "whatsapp",
    "meta", "twitter", "linkedin", "amazon", "netflix", "spotify", "ebay", "alibaba",
    "aliexpress", "adobe", "dropbox", "docusign", "wellsfargo", "chase", "bankofamerica",
    "citi", "hsbc", "barclays", "santander", "lloyds", "natwest", "americanexpress", "amex",
    "visa", "mastercard", "dhl", "fedex", "ups", "usps", "royalmail", "post", "steam",
    "steamcommunity", "roblox", "epicgames", "discord", "telegram", "binance", "coinbase",
    "metamask", "blockchain", "kraken", "trustwallet", "ledger", "yahoo", "aol", "att",
    "verizon", "orange", "vodafone", "allegro", "olx", "booking", "airbnb", "irs", "gov",
    "sberbank", "sber", "tinkoff", "tbank", "vtb", "alfabank", "gazprombank", "raiffeisen",
    "gosuslugi", "nalog", "yandex", "mail", "vk", "vkontakte", "ozon", "wildberries",
    "avito", "pochta", "mts", "megafon", "beeline", "tele2", "rostelecom", "qiwi", "yoomoney",
    "webmoney", "kaspi", "halyk", "privatbank", "monobank", "nova", "wise", "revolut", "n26",
]
SUSPICIOUS = ["login", "log-in", "signin", "sign-in", "verify", "verification", "account",
              "update", "secure", "security", "confirm", "password", "passwd", "wallet",
              "unlock", "suspend", "billing", "invoice", "payment", "support", "recover",
              "auth", "session", "webscr", "bonus", "free", "gift", "prize", "claim", "airdrop"]
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
HEX_RE = re.compile(r"[0-9a-f]{16,}")
VOWELS = set("aeiouy")


def safe_split(norm_url: str):
    try:
        return urlsplit("http://" + norm_url)
    except ValueError:
        return urlsplit("http://" + norm_url.replace("[", "").replace("]", ""))


def host_of(norm_url: str) -> str:
    try:
        return (safe_split(norm_url).hostname or "").strip(".")
    except ValueError:
        return ""


def registered_domain(host: str, private=True) -> str:
    """example.co.uk; для частных суффиксов (private=True) — user.github.io."""
    if IP_RE.match(host):
        return host
    e = (_EXTRACT if private else _EXTRACT_ICANN)(host)
    return ".".join(p for p in (e.domain, e.suffix) if p) or host


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _max_run(s: str, pred) -> int:
    best = cur = 0
    for ch in s:
        cur = cur + 1 if pred(ch) else 0
        best = max(best, cur)
    return best


FEATURE_NAMES_V2 = [
    "len", "host_len", "path_len", "query_len", "n_dots", "n_hyphens", "n_underscores",
    "n_slashes", "n_digits", "digit_ratio", "n_special", "n_at", "n_eq", "n_qm", "n_amp",
    "n_percent", "n_tilde", "is_ip", "has_port", "punycode", "n_subdomains", "sub_len",
    "regdom_len", "regdom_digits", "regdom_hyphens", "regdom_entropy", "regdom_vowel_ratio",
    "regdom_max_consonants", "tld_len", "suffix_is_private", "path_depth", "has_query",
    "ext_php", "ext_html", "ext_exe_zip", "host_entropy", "url_entropy", "longest_token",
    "longest_digit_run", "n_hex_runs", "susp_host", "susp_path", "brand_in_regdom",
    "brand_elsewhere", "brand_mismatch", "has_double_slash", "has_http_in_path",
    "has_email_in_url",
]


def url_features_v2(norm_url: str) -> list:
    """norm_url — результат normalize_url (без схемы и www.)."""
    parts = safe_split(norm_url)
    try:
        host = (parts.hostname or "").strip(".")
    except ValueError:
        host = ""
    path, query = parts.path, parts.query
    try:
        has_port = int(parts.port is not None)
    except ValueError:
        has_port = 1
    is_ip = int(bool(IP_RE.match(host)))
    e = _EXTRACT(host)
    e_icann = _EXTRACT_ICANN(host)
    regdom = e.domain if not is_ip else ""
    sub = e.subdomain if not is_ip else ""
    suffix_is_private = int(e.suffix != e_icann.suffix)
    rest = (sub + "/" + path + "?" + query).lower()
    tokens = re.split(r"[./?=&_\-:~%+]", norm_url)
    n_digits = sum(ch.isdigit() for ch in norm_url)
    letters = [c for c in regdom if c.isalpha()]
    brand_in_regdom = int(any(b in regdom for b in BRANDS if len(b) >= 4) or regdom in BRANDS)
    brand_elsewhere = sum(1 for b in BRANDS if len(b) >= 4 and b in rest)
    last = path.rsplit("/", 1)[-1].lower()
    return [
        len(norm_url), len(host), len(path), len(query),
        norm_url.count("."), norm_url.count("-"), norm_url.count("_"), norm_url.count("/"),
        n_digits, n_digits / max(len(norm_url), 1),
        sum(not ch.isalnum() for ch in norm_url), norm_url.count("@"), norm_url.count("="),
        norm_url.count("?"), norm_url.count("&"), norm_url.count("%"), norm_url.count("~"),
        is_ip, has_port, int("xn--" in host),
        len([s for s in sub.split(".") if s]), len(sub),
        len(regdom), sum(c.isdigit() for c in regdom), regdom.count("-"), _entropy(regdom),
        sum(c in VOWELS for c in letters) / max(len(letters), 1),
        _max_run(regdom, lambda c: c.isalpha() and c not in VOWELS),
        len(e_icann.suffix), suffix_is_private,
        len([p for p in path.split("/") if p]), int(bool(query)),
        int(last.endswith((".php", ".asp", ".aspx", ".cgi"))),
        int(last.endswith((".html", ".htm"))),
        int(last.endswith((".exe", ".zip", ".rar", ".apk", ".scr", ".msi", ".js"))),
        _entropy(host), _entropy(norm_url), max((len(t) for t in tokens), default=0),
        _max_run(norm_url, str.isdigit), len(HEX_RE.findall(norm_url.lower())),
        sum(w in host for w in SUSPICIOUS), sum(w in (path + query).lower() for w in SUSPICIOUS),
        brand_in_regdom, min(brand_elsewhere, 5), int(brand_elsewhere > 0 and not brand_in_regdom),
        int("//" in path), int("http" in (path + query).lower()),
        int(bool(re.search(r"[^/?&=]+(@|%40)[^/?&=]+\.[a-z]{2,}", path + "?" + query))),
    ]
