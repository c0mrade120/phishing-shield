"""Признаки страницы по HTML/DOM (вторая ступень: модель по содержимому).

Повторяют смысл столбцов PhiUSIIL, которые content script может посчитать сам.
Определения DomainTitleMatchScore / URLTitleMatchScore в PhiUSIIL описаны неточно,
поэтому здесь приближение: доля символов слов заголовка, найденных в домене/URL (0..100).
"""
import re
from urllib.parse import urljoin, urlsplit

PAGE_FEATURES = [
    "IsHTTPS", "LineOfCode", "LargestLineLength", "HasTitle", "DomainTitleMatchScore",
    "URLTitleMatchScore", "HasFavicon", "IsResponsive", "HasDescription", "NoOfPopup",
    "NoOfiFrame", "HasExternalFormSubmit", "HasSocialNet", "HasSubmitButton", "HasHiddenFields",
    "HasPasswordField", "Bank", "Pay", "Crypto", "HasCopyrightInfo", "NoOfImage", "NoOfCSS",
    "NoOfJS", "NoOfSelfRef", "NoOfEmptyRef", "NoOfExternalRef",
]
# «устойчивый» набор без признаков размера страницы (в PhiUSIIL фишинговые страницы часто
# сохранены пустыми/мёртвыми, и размер страницы становится артефактом)
SIZE_FEATURES = {"LineOfCode", "LargestLineLength", "NoOfImage", "NoOfCSS", "NoOfJS",
                 "NoOfSelfRef", "NoOfEmptyRef", "NoOfExternalRef"}
ROBUST_FEATURES = [f for f in PAGE_FEATURES if f not in SIZE_FEATURES]

SOCIAL = ("facebook.com", "twitter.com", "x.com/", "instagram.com", "linkedin.com",
          "youtube.com", "vk.com", "t.me/", "tiktok.com", "ok.ru")
A_HREF = re.compile(r"<a\b[^>]*?href\s*=\s*[\"']?([^\"'\s>]*)", re.I)
FORM_ACTION = re.compile(r"<form\b[^>]*?action\s*=\s*[\"']?([^\"'\s>]*)", re.I)


def _match_score(title: str, target: str) -> float:
    words = [w for w in re.findall(r"[a-z0-9]+", title.lower()) if len(w) >= 3]
    if not words:
        return 0.0
    tot = sum(len(w) for w in words)
    return 100.0 * sum(len(w) for w in words if w in target.lower()) / tot


def page_features(html: str, url: str) -> dict:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    lines = html.split("\n")
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
    text = re.sub(r"<[^>]+>", " ", html).lower()

    def _host(h):
        try:
            return (urlsplit(urljoin(url, h)).hostname or "").lower()
        except ValueError:
            return ""
    hrefs = A_HREF.findall(html)
    empty = sum(1 for h in hrefs if h in ("", "#") or h.lower().startswith("javascript:"))
    real = [h for h in hrefs if not (h in ("", "#") or h.lower().startswith(("javascript:", "mailto:", "tel:")))]
    ext = sum(1 for h in real if _host(h) and _host(h) != host)
    self_ref = len(real) - ext
    actions = FORM_ACTION.findall(html)
    ext_form = any(a.lower().startswith(("http://", "https://", "//")) and _host(a) != host for a in actions)
    low = html.lower()
    return {
        "IsHTTPS": int(parts.scheme == "https"),
        "LineOfCode": len(lines),
        "LargestLineLength": max((len(l) for l in lines), default=0),
        "HasTitle": int(bool(title)),
        "DomainTitleMatchScore": _match_score(title, host),
        "URLTitleMatchScore": _match_score(title, url),
        "HasFavicon": int(bool(re.search(r"<link[^>]+rel=[\"']?[^>]*icon", html, re.I))),
        "IsResponsive": int(bool(re.search(r"<meta[^>]+name=[\"']?viewport", html, re.I))),
        "HasDescription": int(bool(re.search(r"<meta[^>]+name=[\"']?description", html, re.I))),
        "NoOfPopup": low.count("window.open("),
        "NoOfiFrame": len(re.findall(r"<iframe\b", html, re.I)),
        "HasExternalFormSubmit": int(ext_form),
        "HasSocialNet": int(any(s in low for s in SOCIAL)),
        "HasSubmitButton": int(bool(re.search(r"type\s*=\s*[\"']?submit|<button\b", html, re.I))),
        "HasHiddenFields": int(bool(re.search(r"type\s*=\s*[\"']?hidden", html, re.I))),
        "HasPasswordField": int(bool(re.search(r"type\s*=\s*[\"']?password", html, re.I))),
        "Bank": int("bank" in text), "Pay": int("pay" in text), "Crypto": int("crypto" in text),
        "HasCopyrightInfo": int("©" in html or "&copy;" in low or "copyright" in text),
        "NoOfImage": len(re.findall(r"<img\b", html, re.I)),
        "NoOfCSS": len(re.findall(r"<link[^>]+stylesheet|<style\b", html, re.I)),
        "NoOfJS": len(re.findall(r"<script\b", html, re.I)),
        "NoOfSelfRef": self_ref, "NoOfEmptyRef": empty, "NoOfExternalRef": ext,
    }
