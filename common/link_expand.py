"""«Куда на самом деле ведёт ссылка»: снимаем обёртки и раскрываем сокращатели.

1) Обёртки почты и соцсетей (адрес назначения лежит в параметре ссылки, сеть не нужна):
   google.com/url?q=…, away.vk.com/away.php?to=…, click.mail.ru/redir?u=…, checklink.mail.ru,
   l.facebook.com/l.php?u=…, youtube.com/redirect?q=…, yandex sba/redirect и т.п.
2) Сокращатели (bit.ly, clck.ru, vk.cc, t.co …): сервис сам делает запрос HEAD и читает
   заголовок Location, не загружая страницу и не выполняя её код. Браузер пользователя на
   сокращённую ссылку при этом не переходит. Не больше 5 переходов, 3 секунды на каждый.
"""
import urllib.error
import urllib.request
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from common import net_guard

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) phishing-shield/1.2"}
MAX_HOPS = 5

# хост (или его окончание) -> параметры, в которых лежит настоящий адрес
WRAPPERS = {
    "google.com/url": ("q", "url"), "away.vk.com": ("to",), "vk.com/away.php": ("to",),
    "click.mail.ru": ("u", "url"), "checklink.mail.ru": ("url", "u"), "r.mail.ru": ("u", "url"),
    "l.facebook.com": ("u",), "lm.facebook.com": ("u",), "l.instagram.com": ("u",),
    "youtube.com/redirect": ("q",), "t.me/iv": ("url",), "sba.yandex.net": ("url",),
    "yandex.ru/redirect": ("url",), "slack-redir.net": ("url",), "steamcommunity.com/linkfilter": ("url", "u"),
    "ok.ru/dk": ("st.link",), "safelinks.protection.outlook.com": ("url",),
}
SHORTENERS = {
    "bit.ly", "bitly.com", "t.co", "tinyurl.com", "goo.gl", "goo.su", "clck.ru", "vk.cc", "is.gd", "v.gd",
    "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at", "tiny.cc", "t.ly", "s.id", "lnk.to",
    "u.to", "qps.ru", "ya.cc", "surl.li", "inlnk.ru", "kurl.ru", "gclnk.com", "urlz.fr", "shorter.me",
    "tr.ee", "linktr.ee", "x.co", "bl.ink", "short.io", "trib.al", "dub.sh", "t2m.io", "zpr.io", "aka.ms",
}


def unwrap(href: str) -> str:
    """Достаёт адрес назначения из ссылки-обёртки. Сеть не используется."""
    for _ in range(3):
        try:
            s = urlsplit(href)
        except ValueError:
            return href
        host = (s.hostname or "").lower().removeprefix("www.")
        key = None
        for k in WRAPPERS:
            khost, _, kpath = k.partition("/")
            if (host == khost or host.endswith("." + khost)) and s.path.startswith("/" + kpath):
                key = k
                break
        if not key:
            return href
        q = parse_qs(s.query)
        target = next((q[p][0] for p in WRAPPERS[key] if p in q and q[p]), None)
        if not target:
            return href
        target = unquote(target) if "%" in target and "://" not in target else target
        if not target.lower().startswith(("http://", "https://")):
            return href
        href = target
    return href


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _is_shortener(url: str) -> bool:
    try:
        h = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return False
    return h in SHORTENERS


def expand(href: str, network: bool = True, timeout: float = 5.0) -> dict:
    """{'final': адрес назначения, 'chain': [все шаги], 'expanded': bool, 'error': str|None}."""
    chain = [href]
    cur = unwrap(href)
    if cur != href:
        chain.append(cur)
    error = None
    hops = 0
    while network and hops < MAX_HOPS and _is_shortener(cur):
        hops += 1
        ok, why = net_guard.public_url(cur)              # версия 1.14: не ходим в локальную сеть (SSRF)
        if not ok:
            error = why
            break
        try:
            req = urllib.request.Request(cur, headers=UA, method="HEAD")
            try:
                with _opener.open(req, timeout=timeout) as r:
                    loc = r.headers.get("Location")
            except urllib.error.HTTPError as e:          # 301/302 приходят сюда: читаем Location
                loc = e.headers.get("Location") if e.code in (301, 302, 303, 307, 308) else None
                if not loc:
                    error = f"HTTP {e.code}"
            if not loc:
                break
            nxt = unwrap(urljoin(cur, loc))
            if nxt == cur or not nxt.lower().startswith(("http://", "https://")):
                break
            cur = nxt
            chain.append(cur)
        except Exception as e:
            error = type(e).__name__
            break
    return {"final": cur, "chain": chain, "expanded": len(chain) > 1,
            "shortener": _is_shortener(chain[0]), "error": error}
