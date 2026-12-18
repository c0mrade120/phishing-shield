"""Пункты 14 и 19 плана (версия 1.11): цепочки перенаправлений.

trace(href)   — анализатор ссылки без открытия в браузере: сервис сам проходит по цепочке
                (обёртки почты и соцсетей без сети; HTTP 301/302/303/307/308 — запросом HEAD, при отказе GET
                без чтения тела; на конечной странице читаются первые 64 КБ HTML только чтобы найти
                <meta refresh> и location=…; скрипты не выполняются, страница в браузере не открывается).
                Для каждого шага — как перешли, вердикт по адресу; для конца — что там (страница, файл, картинка).
chain_rules() — правила для цепочки, которую расширение видело при открытии вкладки (background.js).
"""
import re
import urllib.error
import urllib.request
from urllib.parse import unquote, urljoin, urlsplit

from common import net_guard
from common.link_expand import SHORTENERS, unwrap
from common.url_features_v2 import registered_domain

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36",
      "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "ru,en;q=0.8"}
MAX_HOPS = 8
EXEC_EXT = {"exe", "msi", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "ps1", "hta", "lnk",
            "apk", "xapk", "jar", "dll", "cpl", "msix", "appx", "iso", "img", "vhd", "reg", "dmg", "pkg"}
ARCH_EXT = {"zip", "rar", "7z", "tar", "gz", "cab", "arj"}
META_RE = re.compile(rb"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?\s*\d+\s*;\s*url\s*=\s*['"]?([^"'>\s]+)""", re.I)
JS_RE = re.compile(rb"""(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"']{4,500})["']|location\.(?:replace|assign)\(\s*["']([^"']{4,500})["']""", re.I)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def rd(url: str) -> str:
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return registered_domain(h, private=False) if h else ""


def ext_of(name: str) -> str:
    name = unquote(name or "").lower().split("?")[0].split("#")[0].rstrip("/")
    last = name.rsplit("/", 1)[-1]
    return last.rsplit(".", 1)[-1] if "." in last else ""


def file_kind(url: str, ctype: str = "", disp: str = "") -> dict:
    """Что лежит по адресу: страница, файл программы, архив, документ, картинка."""
    fname = ""
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", disp or "", re.I)
    if m:
        fname = unquote(m.group(1)).strip()
    if not fname:
        last = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
        fname = last if "." in last else ""
    e = ext_of(fname)
    ct = (ctype or "").split(";")[0].strip().lower()
    double = bool(re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|mp3)\.(exe|scr|js|vbs|bat|cmd|lnk|hta|com|pif)$", fname.lower()))
    if e in EXEC_EXT or ct in ("application/x-msdownload", "application/x-msdos-program", "application/vnd.android.package-archive",
                               "application/java-archive", "application/x-ms-installer"):
        kind = "program"
    elif e in ARCH_EXT or ct in ("application/zip", "application/x-rar-compressed", "application/x-7z-compressed"):
        kind = "archive"
    elif ct.startswith("text/html") or ct.startswith("application/xhtml") or (not ct and not e):
        kind = "page"
    elif ct.startswith("image/"):
        kind = "image"
    elif ct in ("application/pdf",) or e in ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "rtf", "txt"):
        kind = "document"
    elif "attachment" in (disp or "").lower() or ct == "application/octet-stream":
        kind = "file"
    else:
        kind = "page" if ct.startswith("text/") else "file"
    return {"kind": kind, "name": fname[:120], "ext": e, "ctype": ct, "double_ext": double}


KIND_TEXT = {"page": "веб-страница", "program": "файл программы", "archive": "архив", "image": "картинка",
             "document": "документ", "file": "файл для скачивания"}


def _step(url, timeout):
    """Один запрос без перехода: (код, Location, Content-Type, Content-Disposition, первые 64 КБ HTML или b'')."""
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, headers=UA, method=method)
        try:
            with _opener.open(req, timeout=timeout) as r:
                ct = r.headers.get("Content-Type", "")
                body = b""
                if method == "GET" and ct.lower().startswith(("text/html", "application/xhtml")):
                    body = r.read(65536)
                elif method == "HEAD" and ct.lower().startswith(("text/html", "application/xhtml")):
                    continue                      # для HTML нужен GET: ищем meta refresh и location=
                return r.status, None, ct, r.headers.get("Content-Disposition", ""), body
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                return e.code, e.headers.get("Location"), e.headers.get("Content-Type", ""), "", b""
            if method == "HEAD" and e.code in (403, 405, 400, 501):
                continue                          # сервер не любит HEAD: пробуем GET
            return e.code, None, e.headers.get("Content-Type", ""), "", b""
    return 0, None, "", "", b""


def trace(href: str, check, network: bool = True, timeout: float = 5.0) -> dict:
    """check(url) -> вердикт сервиса по адресу ({'level', 'why', 'p', 'risk'})."""
    steps = [{"url": href, "how": "исходная ссылка"}]
    cur = href
    kind = None
    error = None
    for _ in range(MAX_HOPS):
        un = unwrap(cur)
        if un != cur:
            cur = un
            steps.append({"url": cur, "how": "обёртка снята (адрес был внутри ссылки)"})
            continue
        if not network:
            break
        ok, why = net_guard.public_url(cur)            # версия 1.14: не ходим в локальную сеть (SSRF)
        if not ok:
            error = f"{why}: такой адрес сервис не запрашивает"
            steps[-1]["note"] = why
            break
        try:
            code, loc, ct, disp, body = _step(cur, timeout)
        except Exception as e:  # noqa: BLE001
            error = f"{type(e).__name__}"
            break
        steps[-1]["status"] = code
        if loc:
            nxt = urljoin(cur, loc)
            if nxt == cur or not nxt.lower().startswith(("http://", "https://")):
                break
            cur = nxt
            steps.append({"url": cur, "how": f"перенаправление сервера (HTTP {code})"})
            continue
        if code and code >= 400:
            error = f"сайт ответил ошибкой HTTP {code}"
        kind = file_kind(cur, ct, disp)
        nxt = None
        if body:
            m = META_RE.search(body)
            if m:
                nxt, how = urljoin(cur, m.group(1).decode("utf-8", "replace").strip("'\"")), "перенаправление страницы (meta refresh)"
            else:
                m = JS_RE.search(body)
                if m and len(body) < 20000:      # короткая страница, которая только переадресует скриптом
                    nxt, how = urljoin(cur, (m.group(1) or m.group(2)).decode("utf-8", "replace")), "перенаправление скриптом (location=…)"
        if nxt and nxt != cur and nxt.lower().startswith(("http://", "https://")):
            cur = nxt
            steps.append({"url": cur, "how": how})
            kind = None
            continue
        break
    if len(steps) >= MAX_HOPS + 1:
        error = error or f"больше {MAX_HOPS} перенаправлений, дальше не проверяли"
    order = ["safe", "notice", "caution", "danger"]
    worst = "safe"
    for s in steps:
        r = check(s["url"])
        s.update(level=r["level"], why=r["why"], domain=rd(s["url"]), risk=r.get("risk", 0))
        if s["domain"] in SHORTENERS or (urlsplit(s["url"]).hostname or "").removeprefix("www.") in SHORTENERS:
            s["note"] = "сокращатель ссылок"
        if order.index(s["level"] if s["level"] in order else "safe") > order.index(worst):
            worst = s["level"]
    final = steps[-1]
    rules = chain_rules([s["url"] for s in steps])
    notes = list(rules["notes"])
    level = worst
    if kind and kind["kind"] in ("program", "archive") and level == "safe":
        level = "notice"
        notes.append(f"ссылка скачивает {KIND_TEXT[kind['kind']]} {kind['name'] or ''}".strip() +
                     ": запускайте его, только если ждали этот файл от этого сайта")
    if kind and kind.get("double_ext"):
        level = "danger"
        notes.append(f"у файла двойное расширение ({kind['name']}): это программа, которая притворяется документом")
    if rules["strong"] and order.index(level) < order.index("caution"):
        level = "caution"
    bad_mid = [s for s in steps[:-1] if s["level"] in ("caution", "danger")]
    if bad_mid and final["level"] == "safe":
        notes.append(f"по дороге ссылка проходит через {bad_mid[0]['domain']}, который похож на фишинговый")
    why = (final["why"] if final["level"] != "safe" else
           bad_mid[0]["why"] if bad_mid else notes[0] if notes else "ни один шаг не похож на фишинг")
    return {"steps": steps, "final": final["url"], "final_domain": final["domain"], "hops": len(steps) - 1,
            "kind": kind, "kind_text": KIND_TEXT.get((kind or {}).get("kind"), "не удалось узнать"),
            "level": level, "why": why, "notes": notes, "error": error}


def chain_rules(urls: list) -> dict:
    """Правила для цепочки адресов (от первого к последнему)."""
    urls = [u for u in urls if u][:12]
    doms = []
    for u in urls:
        d = rd(u)
        if d and (not doms or doms[-1] != d):
            doms.append(d)
    notes, strong = [], []
    if len(set(doms)) >= 4:
        notes.append(f"ссылка прошла через {len(set(doms))} разных сайта: " + " → ".join(doms[:6]) +
                     ". Длинные цепочки через разные сайты используют, чтобы спрятать конечный адрес от проверок")
    for a, b in zip(urls, urls[1:]):
        if a.lower().startswith("https://") and b.lower().startswith("http://"):
            notes.append(f"по дороге защищённое соединение сменилось на незащищённое ({rd(b)})")
            break
    # открытая переадресация: адрес назначения целиком лежит в параметре ссылки известного сайта
    for a, b in zip(urls, urls[1:]):
        try:
            q = unquote(urlsplit(a).query).lower()
        except ValueError:
            continue
        if rd(a) != rd(b) and rd(b) and rd(b) in q and "://" in q:
            notes.append(f"переход на {rd(b)} спрятан в ссылке сайта {rd(a)} (открытая переадресация): "
                         f"ссылка выглядит как {rd(a)}, а ведёт на другой сайт")
            break
    return {"domains": doms, "notes": notes, "strong": strong}
